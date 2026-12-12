//! The webhook client: one HTTP(S) POST, as lib/notify.sh does it with
//! `curl -fsS --max-time 10 -X POST` — success is any status below 400, the
//! whole exchange is limited to the given time, redirects are not followed.
//!
//! TLS is rustls on AWS-LC (TLS 1.2 and 1.3), checked against the system's
//! trust store (`SSL_CERT_FILE` / `SSL_CERT_DIR` override it, as for curl).
//! `https_proxy` / `HTTPS_PROXY`, `http_proxy` and `no_proxy` / `NO_PROXY` are
//! honoured like curl honours them, for `http://` proxies.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

/// A parsed `http(s)://[user[:pass]@]host[:port][/path][?query]` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Url {
    https: bool,
    userinfo: Option<String>,
    host: String,
    port: u16,
    /// path and query, at least `/`
    target: String,
}

fn parse_url(url: &str) -> Option<Url> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    // the fragment never goes on the wire
    let rest = rest.split('#').next().unwrap_or("");
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, target) = rest.split_at(split);
    let target = if target.starts_with('?') {
        format!("/{target}")
    } else if target.is_empty() {
        "/".to_owned()
    } else {
        target.to_owned()
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, authority),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (hostport, if https { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some(Url {
        https,
        userinfo,
        host: host.to_ascii_lowercase(),
        port,
        target,
    })
}

/// `%XX` decoding, for credentials in a URL.
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%'
            && let Some(h) = b.get(i + 1..i + 3)
            && let Ok(h) = std::str::from_utf8(h)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn basic(userinfo: &str) -> String {
    format!(
        "Basic {}",
        ca_core::b64::encode(&percent_decode(userinfo), true)
    )
}

fn env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

/// curl's `no_proxy`: `*`, or names that match the host or end its domain.
fn no_proxy(host: &str) -> bool {
    let Some(list) = env(&["no_proxy", "NO_PROXY"]) else {
        return false;
    };
    list.split([',', ' '])
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .any(|e| e == "*" || host == e || host.ends_with(&format!(".{e}")))
}

/// The proxy for this URL, if one is set and the host is not excluded.
fn proxy_for(url: &Url) -> Option<Url> {
    if no_proxy(&url.host) {
        return None;
    }
    // curl reads http_proxy only in lower case (HTTP_PROXY may come from a request header in CGI)
    let p = if url.https {
        env(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])
    } else {
        env(&["http_proxy", "all_proxy", "ALL_PROXY"])
    }?;
    let p = if p.contains("://") {
        p
    } else {
        format!("http://{p}")
    };
    parse_url(&p).filter(|u| !u.https)
}

fn left(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "timed out".to_owned())
}

fn connect(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("could not resolve host: {host}"))?
        .collect();
    let mut last = format!("could not connect to {host} port {port}");
    for a in addrs {
        match TcpStream::connect_timeout(&a, left(deadline)?) {
            Ok(s) => {
                s.set_nodelay(true).ok();
                return Ok(s);
            }
            Err(e) => last = format!("could not connect to {host} port {port}: {e}"),
        }
    }
    Err(last)
}

fn set_timeouts(s: &TcpStream, deadline: Instant) -> Result<(), String> {
    let d = left(deadline)?;
    s.set_read_timeout(Some(d)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(d)).map_err(|e| e.to_string())
}

/// Read up to the end of the response head (or what fits in 16 KiB) and
/// return the status code.
fn read_status(r: &mut dyn Read, s: &TcpStream, deadline: Instant) -> Result<u16, String> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        set_timeouts(s, deadline)?;
        let n = r.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(buf.get(..n).unwrap_or_default());
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 16_384 {
            break;
        }
    }
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut f = line.split_ascii_whitespace();
    match (f.next(), f.next().and_then(|c| c.parse::<u16>().ok())) {
        (Some(v), Some(code)) if v.starts_with("HTTP/") => Ok(code),
        _ => Err("not an HTTP response".to_owned()),
    }
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for c in found.certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err("no trusted CA certificates found on this system".to_owned());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// POST `body` to `url` with `headers`; Ok(status) for a status below 400.
pub(crate) fn post(
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<u16, String> {
    let u = parse_url(url).ok_or("malformed URL")?;
    let proxy = proxy_for(&u);
    send(&u, proxy.as_ref(), headers, body, timeout)
}

fn send(
    u: &Url,
    proxy: Option<&Url>,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<u16, String> {
    let deadline = Instant::now() + timeout;
    let (host, port) = proxy.map_or((u.host.as_str(), u.port), |p| (p.host.as_str(), p.port));
    let mut tcp = connect(host, port, deadline)?;
    set_timeouts(&tcp, deadline)?;
    let proxy_auth = proxy.and_then(|p| p.userinfo.as_deref()).map(basic);

    let hostport = if u.port == if u.https { 443 } else { 80 } {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    };
    if u.https && proxy.is_some() {
        let mut req = format!(
            "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n",
            u.host, u.port, u.host, u.port
        );
        if let Some(a) = &proxy_auth {
            req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
        }
        req.push_str("\r\n");
        tcp.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut t = tcp.try_clone().map_err(|e| e.to_string())?;
        let code = read_status(&mut t, &tcp, deadline)?;
        if !(200..300).contains(&code) {
            return Err(format!("the proxy refused the tunnel (HTTP {code})"));
        }
    }

    let mut req = if !u.https && proxy.is_some() {
        format!("POST http://{hostport}{} HTTP/1.1\r\n", u.target)
    } else {
        format!("POST {} HTTP/1.1\r\n", u.target)
    };
    req.push_str(&format!(
        "Host: {hostport}\r\nUser-Agent: ca/{}\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n",
        ca_core::VERSION,
        body.len()
    ));
    if let Some(ui) = &u.userinfo {
        req.push_str(&format!("Authorization: {}\r\n", basic(ui)));
    }
    if !u.https
        && let Some(a) = &proxy_auth
    {
        req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut wire = req.into_bytes();
    wire.extend_from_slice(body);

    let code = if u.https {
        let name = ServerName::try_from(u.host.clone()).map_err(|_| "bad host name")?;
        let conn = rustls::ClientConnection::new(tls_config()?, name).map_err(|e| e.to_string())?;
        let sock = tcp.try_clone().map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, sock);
        tls.write_all(&wire).map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        read_status(&mut tls, &tcp, deadline)?
    } else {
        tcp.write_all(&wire).map_err(|e| e.to_string())?;
        let mut t = tcp.try_clone().map_err(|e| e.to_string())?;
        read_status(&mut t, &tcp, deadline)?
    };
    if code >= 400 {
        return Err(format!("HTTP {code}"));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("https://hooks.example/abc?x=1#frag").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.target.as_str()),
            (true, "hooks.example", 443, "/abc?x=1")
        );
        let u = parse_url("http://u:p%40ss@Ntfy.SH:8080").unwrap();
        assert_eq!(u.userinfo.as_deref(), Some("u:p%40ss"));
        assert_eq!(
            (u.host.as_str(), u.port, u.target.as_str()),
            ("ntfy.sh", 8080, "/")
        );
        assert_eq!(parse_url("https://h?q").unwrap().target, "/?q");
        assert!(parse_url("ftp://h/").is_none());
        assert!(parse_url("https://:80/").is_none());
        assert_eq!(percent_decode("p%40ss%zz"), b"p@ss%zz");
    }

    #[test]
    fn plain_http_post() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.ends_with(b"hello") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            String::from_utf8(got).unwrap()
        });
        let u = parse_url(&format!("http://127.0.0.1:{port}/hook")).unwrap();
        let code = send(
            &u,
            None,
            &[("Content-Type", "text/plain")],
            b"hello",
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(code, 204);
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /hook HTTP/1.1\r\n"));
        assert!(req.contains("Content-Length: 5\r\n"));
        assert!(req.contains("Content-Type: text/plain\r\n"));
    }
}
