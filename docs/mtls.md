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

## Why a route?

A route is what `ca` calls the pair: one certificate for the proxy to show to the app, and one for
the app to show to the proxy. `ca route snippet` prints the nginx configuration for both ends, with
the certificate paths and the app's address filled in. On the app's side it only accepts the
certificate that belongs to this route, so even another client with a certificate from your CA is
turned away.
