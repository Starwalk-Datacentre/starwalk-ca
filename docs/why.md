# Why you might want this

If you run a few servers of your own, at home or for a small team, this page is for you. You don't
need to know anything about certificates. By the end you'll know what problem StarWalk CA solves,
how, and whether it's worth ten minutes of your time.

## When your servers talk to each other

Say you have a proxy in front of an app, and the app talks to a database. Every time they talk,
the data travels over your network. On most home and office networks that's plain HTTP, which
means anything else on the network can read it, whether that's a laptop with malware on it, a
guest on your wifi, or another VM on the same host. With a bit more effort, it can change the
data on the way through, too.

```mermaid
flowchart LR
  A["Your proxy"] -->|"plain HTTP"| B["Your app"]
  E["Anything else on the network"] -.->|"can read it"| A
```

The fix is HTTPS, which scrambles the data so only the two ends can read it. And HTTPS needs a
certificate.

## What a certificate is

A certificate is like an ID card for a server. It says "I really am `web-1.internal`", and it's
signed by someone your devices already trust. For websites on the internet, that someone is a public
authority such as Let's Encrypt, and the certificates are free.

But Let's Encrypt is built for websites on the internet. It can't vouch for names that only exist on your own
network, like `web-1.internal`. So people end up choosing between three things:

- **Plain HTTP.** Nothing to set up, and anyone on the network can read it.
- **A self-signed certificate.** Your browser warns you, you click "continue anyway", and after
  a while you stop reading the warning. That's a bad habit to build, because one day the warning will
  be real and you won't notice.
- **Your own certificate authority**, which is the proper answer.

## What a certificate authority is

Think of the ID office at a company. It hands out badges, and every door in the building trusts a
badge from that office. You trust the office once, and then every badge it issues just works. Badges
also expire, so a lost one stops being useful after a while.

A certificate authority (CA) is that office for your servers. You tell your devices to trust it once,
and after that every server it issues a certificate to is trusted too. No more warnings.

Running one by hand is a lot of fiddly work, though. You make a key, sign a request, copy the files
to the right place, reload the service and then do it all again before the certificate expires. People
forget, and a certificate that expires on a Saturday takes a service down with it.

## What StarWalk CA does

It's the ID office and the courier in one. You run `ca` on one machine, which we call the control
plane. From there it:

1. signs a certificate for each of your servers (we call those node servers, or nodes),
2. sends it over the SSH you already use and puts it in the right place,
3. reloads the service and checks that it still works,
4. does it all again before the certificate expires, and
5. puts the old one back if anything goes wrong.

Certificates last 7 days by default. That sounds short, but nobody has to renew them, so short costs
you nothing. And a certificate that leaks stops working within days.

The private key for each certificate is made on the node server itself and never leaves it.

## What it gets you

- **Others on your network can't read or change** the traffic between your servers, once your
  services use their certificates.
- **Your servers can prove who they are.** A client can check it's talking to the real database, and
  not something pretending to be it.
- **With mTLS, the app only answers your proxy.** Both sides show a certificate, so something else
  on the network that can reach the app still can't use it. This part is optional.
- **Nothing new listens on your servers.** The control plane connects to them over SSH, and there's no
  extra service running on the nodes. The only exception is a few minutes while you enroll one.
- **Certificates don't expire unnoticed.** A failed renewal shows up in `ca status`, and in alerts if
  you set them up, and the old certificate stays in place.

```mermaid
flowchart LR
  A["Your proxy"] ==>|"encrypted, and each side checks the other"| B["Your app"]
  E["Anything else on the network"] -.->|"sees scrambled data"| A
```

## What it doesn't do

It's better to know this now than to find out later.

- **It doesn't issue publicly trusted certificates**, the kind a browser accepts for a website on the
  internet. Use Let's Encrypt for those.
- **It isn't magic.** If someone gets root on the control plane, they can use your CA, so keep that
  machine small and look after it. If someone gets root on a node, they own that node's keys.
- **It's young.** We run it ourselves, but not many other people have yet, and nobody outside the
  project has audited the code. The README lists the [known limits](../README.md#known-limits) in
  full.
- **A replaced certificate stays valid until it expires.** A route between a proxy
  and an app can check the CA's revocation list and refuse it at once (`--check-revocation`). Other
  services accept it until it expires. That is why certificates are short-lived.

## Is it for you?

It probably is if you have two or more Linux servers that you reach over SSH, running things like
nginx, HAProxy, Caddy or PostgreSQL, and you'd like the traffic between them encrypted without
having to babysit expiry dates.

If so, the [quick start](../README.md#quick-start) gets the control plane running in a few minutes,
and [your first certificate](getting-started.md) walks you through the first server.

If something on this page didn't make sense, that's our fault and not yours. Please tell us in
[Discussions](https://github.com/Starwalk-Datacentre/starwalk-ca/discussions), and we'll fix the
page.

<!-- Once the booking link is ready, add this to the last paragraph above:
You can also [book 20 minutes with me](https://cal.com/YOUR-HANDLE/20min) and tell me where it lost you. Please don't share keys, passwords or server details on the call.
-->
