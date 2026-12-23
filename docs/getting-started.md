# Your first certificate

This takes you from a fresh install to a real certificate on a real server, with nginx serving it.
Give it about ten minutes.

You'll use two machines. The **control plane** is the one where you installed `ca` (see the
[quick start](../README.md#quick-start)). The **node server**, or just node, is the server that gets
the certificate. Each command below says which machine to run it on, because it matters.

The node server needs nginx running, sudo and SSH. The control plane has to reach it on port 22,
and on port 2222 for the few minutes that enrolling takes. The examples use a node server at
`10.0.0.20`, called `web-1`.

## 1. Prepare the node server

Run this **on the node server**, not on the control plane:

```sh
curl -fsSL --connect-timeout 10 --retry 3 https://getca.starwalk.tech/node | sudo bash
```

It downloads `node-install.sh` from the latest release, checks its signature when `cosign` is
installed, and then runs it. To use a particular release, add `-s -- <version>` after `bash`. If
you'd like to read the script before it runs:

```sh
curl -fsSLO --connect-timeout 10 --retry 3 https://github.com/Starwalk-Datacentre/starwalk-ca/releases/latest/download/node-install.sh
less node-install.sh
sudo bash node-install.sh
```

A node server with no internet gets the same file from the control plane:

```sh
scp /opt/starwalk-ca/current/node/install.sh you@10.0.0.20:ca-node-install.sh
ssh -t you@10.0.0.20 sudo bash ca-node-install.sh
```

It prints a temporary **user**, a **password** and the node's **host key** fingerprints, which are
good for 15 minutes. Your normal SSH setup is not changed.

## 2. Enroll it

Now go back to the **control plane**:

```sh
sudo ca node add web-1 --ip 10.0.0.20 --port 2222 --user bootstrap-xxxxxxxx
```

Use the user name the node printed. `ca` asks for the password, then shows the host key
fingerprints. Answer `y` only if they match what the node printed. This installs the agent on the
node server and closes port 2222 again.

## 3. Issue a certificate

Still on the control plane:

```sh
sudo ca service add nginx --node web-1
sudo ca cert add web-1-tls --node web-1 --service nginx --type server --san web-1.internal
sudo ca renew --cert web-1-tls
```

The node server now has `/etc/certs/web-1-tls.crt` and `/etc/certs/web-1-tls.key`.

## 4. Use it in nginx

Back **on the node server**, create `/etc/nginx/conf.d/web-1.conf`:

```nginx
server {
    listen 443 ssl;
    server_name web-1.internal;

    ssl_certificate     /etc/certs/web-1-tls.crt;
    ssl_certificate_key /etc/certs/web-1-tls.key;

    location / { return 200 "hello from web-1\n"; }
}
```

```sh
sudo nginx -t && sudo systemctl reload nginx
```

On Arch, nginx doesn't read `conf.d` by default. Create the folder and add
`include /etc/nginx/conf.d/*.conf;` inside the `http {` block of `/etc/nginx/nginx.conf` first.

## 5. Check it

On the **control plane**:

```sh
sudo cat /var/lib/ca/pki/certs/root_ca.crt > root_ca.crt
curl --cacert root_ca.crt --resolve web-1.internal:443:10.0.0.20 https://web-1.internal/
sudo ca status --live
```

You should see `hello from web-1`. From now on the certificate renews by itself before it expires.

If something failed, run `sudo ca doctor`, then see [Troubleshooting](troubleshooting.md).

## 6. Trust your CA on your devices

`root_ca.crt` is your CA's public certificate. It's safe to share. Any machine, browser or phone
that should accept your certificates needs to trust it once. After that, every certificate `ca`
issues is trusted too, and the browser warnings go away.

These are the usual steps for each system. The menus move around a little between versions.

| Where | How |
|---|---|
| **Debian, Ubuntu** | Copy it to `/usr/local/share/ca-certificates/starwalk-ca.crt`, then run `sudo update-ca-certificates` |
| **RHEL, Rocky, Alma, Fedora** | Copy it to `/etc/pki/ca-trust/source/anchors/`, then run `sudo update-ca-trust` |
| **Arch** | `sudo trust anchor --store root_ca.crt` |
| **macOS** | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain root_ca.crt` |
| **Windows** | In an administrator prompt: `certutil -addstore -f "ROOT" root_ca.crt` |
| **iPhone and iPad** | Send yourself the file and open it, then install the profile in Settings. Then turn on full trust for it under Settings, General, About, Certificate Trust Settings |
| **Android** | Settings, Security, then install a certificate and choose CA certificate. Some apps ignore certificates you add yourself |
| **Firefox** | It keeps its own list. Settings, Privacy & Security, View Certificates, Authorities, Import |

Programs that bring their own list of trusted CAs, such as Java, Node.js and Python's `certifi`,
need to be pointed at the file too. For a quick test with curl, `--cacert root_ca.crt` is enough.

## Where next

- [mTLS between a proxy and an app](mtls.md), so the app only answers your proxy
- [Templates](templates.md), for services other than nginx, and for certificate lifetimes
- [Running `ca doctor` and reading `ca status`](troubleshooting.md), when something looks wrong
- [The security model](security.md), for what the control plane can and can't do on a node server
