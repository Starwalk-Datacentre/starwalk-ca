# mTLS between a proxy and an app

With normal TLS, only the server shows a certificate, and anyone can connect to it. With mTLS
(mutual TLS), the client shows one too, so a server can accept connections only from the clients you
chose.

The usual case is a proxy in front of an app. With mTLS the app answers only your proxy, and the
proxy only talks to your app. Something else on the network that can reach the app still can't
use it, because it has no certificate from your CA.

## Setting it up

First enroll both node servers as in [your first certificate](getting-started.md). Here they are
`edge-1` (the proxy) and `app-1` (the app), both running nginx. Then, on the control plane, declare
the route:

```sh
sudo ca route add web --domain web.example.com --outreach edge-1 --app app-1
sudo ca renew --route web        # issue and install both certificates
sudo ca route snippet web        # print the nginx config for each end
```

Paste each snippet on its node server and reload nginx. `--outreach` is the proxy side. Repeat
`--outreach` or `--app` for several node servers, and add `--service haproxy` for HAProxy.

If you'd like `ca` to write its part of the configuration for you, see
[installing ca's part on the nodes](templates.md#installing-cas-part-on-the-nodes---install).

## Which names have to match

Each side checks the other's certificate by name, and `ca` puts the names in for you. The
snippet from `ca route snippet` already has the right ones in it. You only need this section if
you write the configuration yourself, or something fails.

```
                  mTLS
  proxy (edge-1) ------> app (app-1)
  shows: web.example.com   shows: app_web
  checks: "app_web"        checks: CN=web.example.com
```

| | Proxy certificate (client) | App certificate (server) |
|---|---|---|
| Name (CN) | the route's `--domain`, here `web.example.com` | `app_<route>`, here `app_web`, or what you gave `--app-cert-name` |
| Also in the certificate | the proxy node's IP address | the same name, and the app node's IP address |
| Where the other side checks it | the app accepts only `CN=web.example.com` | the proxy must verify the name `app_web` |

`app_web` is not a real host name, and nothing needs to resolve it. The proxy connects to the
app by IP address and then compares what the app shows against the name you tell it to expect.
That is what the `proxy_ssl_name` line is for (`verifyhost` in HAProxy). Leave it out and nginx
compares the address in `proxy_pass` (or the name of your `upstream` block) with the certificate,
and the connection fails. In nginx 1.26, which we tested, that is true even when the app's IP
address is in the certificate.

To see the name a route expects, and what is inside a certificate:

```sh
sudo ca route show web          # "app cert name" is the one to use
sudo ca cert show app_web       # the names the certificate really has
sudo ca route check web         # do the issued certificates carry those names?
```

### If it fails

These are the lines nginx writes to its error log, and what each one means.

| You see | What is wrong |
|---|---|
| `502`, and in the proxy's log `upstream SSL certificate does not match "10.0.0.2" while SSL handshaking to upstream` | The proxy checks the wrong name. The name in quotes is what it compared (the address, or the name of your `upstream` block). Add `proxy_ssl_name "app_web";` and `proxy_ssl_server_name on;`, using the name from `ca route show` |
| The same line, but the name in quotes is one you set yourself | That name is not in the app's certificate. Use the `app cert name` from `ca route show` |
| `502`, and `upstream SSL certificate verify error: (2:unable to get issuer certificate)` | `proxy_ssl_trusted_certificate` does not point at your CA's certificate (`root_ca.crt` next to the others) |
| `400 No required SSL certificate was sent` | The proxy did not show its certificate. It needs `proxy_ssl_certificate` and `proxy_ssl_certificate_key` |
| `403` from the app | The proxy's certificate is not the one this route expects: the app accepts only `CN=<the route's domain>`. Compare with `ca route show` |
| `no proxy_ssl_trusted_certificate for proxy_ssl_verify` when nginx starts | `proxy_ssl_verify on;` needs the trusted certificate line next to it |

After you change a configuration, run `sudo nginx -t` and reload. If the test fails, nginx keeps
running the old configuration, so an error in the log can be from before your change.

## Why a route?

A route is what `ca` calls the pair: one certificate for the proxy to show to the app, and one for
the app to show to the proxy. `ca route snippet` prints the nginx configuration for both ends, with
the certificate paths and the app's address filled in. On the app's side it only accepts the
certificate that belongs to this route, so even another client with a certificate from your CA is
turned away.
