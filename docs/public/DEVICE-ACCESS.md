# Accessing and controlling SpudGuard from your devices

How to open the console on your phone, iPad and desktop, and how to use it each day. Finish steps
1 to 4 of [Getting started](GETTING-STARTED.md) first, so that a console is already running.

**Which setup do I want?**

| You want | Use | Takes |
|---|---|---|
| One laptop or desktop, right now | [Option 1: SSH tunnel](#option-1-ssh-tunnel) | 30 seconds |
| Phone, iPad and desktop | [Option 2: VPN and a private HTTPS proxy](#option-2-vpn-and-a-private-https-proxy) (recommended) | An hour or so |
| The same, with no inbound port on the manager | [Option 3: outbound tunnel to a front door](#option-3-outbound-tunnel-to-a-front-door) | A bit longer |

Whichever you choose, **never put the console on the public internet**: no port forward, no public
tunnel service.

This guide uses port **8611**, as `rust/console.example.toml` does. Check that the console's own
file says:

```toml
# /etc/spudguard-shadow/console.toml
bind = "127.0.0.1:8611"
```

## Why it is safe to look from a phone

- **It listens only on loopback.** The console refuses to start on any address but `127.0.0.1` or
  `::1`. Nothing on your network can reach it until you build a private route.
- **There is no JavaScript.** Every page forbids scripts (`script-src 'none'`), and the console
  contains none.
- **Untrusted text cannot act.** Log lines, host names and model output are shown as plain text.
  Hidden and direction-changing characters are replaced by a visible mark.
- **Separate permissions.** A signed-in session can record answers. A short admin unlock allows
  specific changes and tests if configured. The console cannot approve, isolate or release a machine.
- **The sign-in cookie is locked down.** It is `HttpOnly` and `SameSite=Strict`. Over HTTPS it is
  also `Secure`, with the `__Host-` name. A sign-in works only on the route it was made by.
- **Forms are protected.** Each needs its own CSRF token and a same-origin request: `Origin` must
  be the console's own address, and `Sec-Fetch-Site`, if the browser sends it, must be
  `same-origin`.
- **Wrong tickets go nowhere.** A ticket works once, for ten minutes. More than ten sign-in tries a
  minute are refused.

| | Option 1 (plain HTTP inside SSH) | Options 2 and 3 (HTTPS) |
|---|---|---|
| Cookie | `sg_session` | `__Host-sg_session` |
| You can look for | 14 days | 14 days |
| You can answer, change settings and use Admin Mode for | 14 days | 14 days, then sign in again |

---

## Option 1: SSH tunnel

Run this on your computer and leave it open:

```sh
ssh -N -L 127.0.0.1:8611:127.0.0.1:8611 you@manager.example.test
```

Then open **`http://127.0.0.1:8611/`** and [sign in](#enroll-your-devices).

Type the address exactly. `http://localhost:8611/` answers **400**, and so does a different local
port, because the console checks the name it was called by.

### Make it a shortcut

Add this to `~/.ssh/config` on your computer:

```sshconfig
Host spudguard-console
    HostName manager.example.test
    User you
    LocalForward 127.0.0.1:8611 127.0.0.1:8611
    ExitOnForwardFailure yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

From then on: `ssh -N spudguard-console`.

### Keep it open on a Linux desktop (optional)

Save this as `~/.config/systemd/user/spudguard-tunnel.service`:

```ini
[Unit]
Description=SSH tunnel to the SpudGuard console

[Service]
ExecStart=/usr/bin/ssh -N -T -o BatchMode=yes spudguard-console
Restart=on-failure
RestartSec=15s

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now spudguard-tunnel.service
```

It has nobody to ask for a passphrase, so give the tunnel **a key of its own**, without one:

```sh
ssh-keygen -t ed25519 -N '' -C spudguard-tunnel -f ~/.ssh/id_ed25519_spudguard_console
```

Add these two lines to the `Host spudguard-console` part of `~/.ssh/config`, so that this key is
used and no other:

```sshconfig
    IdentityFile ~/.ssh/id_ed25519_spudguard_console
    IdentitiesOnly yes
```

Anyone who copies that key file can use it, so let it do one job only. On the manager, add its
public half to `~/.ssh/authorized_keys` with this in front:

```text
command="/usr/sbin/nologin",restrict,port-forwarding,permitopen="127.0.0.1:8611" ssh-ed25519 AAAA... spudguard-tunnel
```

- **Keep the `command=` part.** Without it the key can still run any command on the manager:
  `restrict` takes away the terminal, not the commands. SSH skips `command=` when you pass `-N`, so
  the tunnel works as before, while a shell or a remote command is refused.
- **`permitopen` limits `-L` to the console's port, and nothing else.** It does not cover `-R`, or
  Unix sockets, through which a key can reach that account's other services. Close both in the
  manager's `/etc/ssh/sshd_config.d/50-spudguard-console.conf`:

  ```text
  Match User you
      AllowTcpForwarding local
      AllowStreamLocalForwarding no
  ```

  Check with `sudo sshd -t`, then reload SSH. This covers every key of that account. If you need
  those forwards for other work, give the tunnel an account of its own.

To check, run `ssh -o ClearAllForwardings=yes spudguard-console id`. The answer must be *This account
is currently not available*, and never your user name.

### Why this option needs a computer that is yours alone

A sign-in here lasts 14 days, as on the HTTPS options. Inside the tunnel the page is plain HTTP,
and a browser sends a cookie for `127.0.0.1` to **every** service on that address, whatever the
port. The cookie stays `HttpOnly` and `SameSite=Strict`, and every form still needs the page's own
token. Even so, use this option only on a computer that is yours alone, do not run a program you do
not trust on it while you are signed in, and **Sign out** when you are done.

---

## Option 2: VPN and a private HTTPS proxy

The recommended setup for a phone, an iPad and a desktop. Your devices join a private network
(Tailscale or WireGuard). A small proxy on the manager answers HTTPS there and passes requests to
the loopback port.

```text
 phone / iPad / desktop ==VPN==> Caddy or nginx ---> console
                                 198.51.100.10:443   127.0.0.1:8611
                                 (VPN address only)  (loopback only)
```

In these examples, `198.51.100.10` stands for the manager's VPN address and `console.example.test`
for the name you choose. Replace both everywhere.

### 1. Join the VPN

Install Tailscale or WireGuard on the manager and on each device. From a device, check that the
manager's VPN address answers. With Tailscale, leave Funnel off: it publishes to the internet.

### 2. Choose a name and a certificate

The name must lead to the manager's **VPN address**, on your devices only. Your phone must trust
its certificate, with no warning to tap through. Pick one:

| Certificate | Good for | Note |
|---|---|---|
| Let's Encrypt with DNS validation | A domain you own | Opens no inbound port. The name appears in public certificate logs, so make it dull. |
| Tailscale's HTTPS certificates | You use Tailscale | The name must be your machine's tailnet name. Use it as `public_host`. |
| Your own certificate authority | No outside dependency | Install its root on every device, and guard its key. |

### 3. Tell the console its name

Add one line to `/etc/spudguard-shadow/console.toml`, and restart the console:

```toml
# Lower case. Add ":PORT" only if you do not use 443.
public_host = "console.example.test"
```

```sh
sudo systemctl restart spudguard-shadow-console.service
```

This opens nothing. It only lets the console accept that name.

### 4. Run a proxy

Choose **one**. Either must do all of the following, and both configurations below do:

- pass `Host`, `Origin` and `Sec-Fetch-Site` through unchanged;
- remove and change none of the console's security headers;
- cache nothing and compress nothing, because the size of a compressed page can leak its form token;
- serve HTTPS only, and send plain HTTP nowhere but a redirect;
- listen on the VPN address only.

#### Caddy

`/etc/caddy/Caddyfile`:

```caddyfile
console.example.test {
	# The VPN address only. Never every address.
	bind 198.51.100.10

	# Your certificate. For Caddy's own authority use: tls internal
	tls /etc/caddy/certs/console.pem /etc/caddy/certs/console.key

	# Caddy already passes Host, Origin and Sec-Fetch-Site unchanged, caches
	# nothing and redirects HTTP to HTTPS. Add no "header" or "encode" lines.
	reverse_proxy 127.0.0.1:8611
}
```

Standard Caddy has **no rate limiter**. The console's own limit of ten sign-in tries a minute still
applies, but behind a proxy it counts all visitors together. If you want a limit for each address,
use nginx, or a Caddy build with the `caddy-ratelimit` module.

#### nginx

`/etc/nginx/conf.d/spudguard-console.conf`. It needs nginx 1.25.1 or newer; on an older one, delete
the `http2 on;` line.

```nginx
limit_req_zone  $binary_remote_addr zone=sg_signin:1m rate=10r/m;
limit_req_zone  $binary_remote_addr zone=sg_pages:1m  rate=10r/s;
limit_conn_zone $binary_remote_addr zone=sg_conns:1m;

# Plain HTTP does one thing: redirect.
server {
    listen 198.51.100.10:80;
    server_name console.example.test;
    server_tokens off;
    return 301 https://console.example.test$request_uri;
}

# Any other name gets no certificate. A request that names one site in TLS and another in Host
# lands here too, and gets no page.
server {
    listen 198.51.100.10:443 ssl default_server;
    server_tokens off;
    ssl_reject_handshake on;
    return 421;
}

server {
    listen 198.51.100.10:443 ssl;
    http2 on;
    server_name console.example.test;

    ssl_certificate     /etc/nginx/certs/console.pem;
    ssl_certificate_key /etc/nginx/certs/console.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    server_tokens       off;

    # Pages hold a form token, so never compress them (the BREACH attack).
    gzip off;

    # Limits for each address.
    limit_req_status  429;
    limit_conn_status 429;
    limit_conn        sg_conns 16;
    client_max_body_size 16k;

    # The console checks Host. Origin and Sec-Fetch-Site pass through by themselves.
    # Add no proxy_hide_header and no add_header: the console sends its own.
    proxy_http_version 1.1;
    proxy_set_header Host $host;

    # Keep no copy of a page, in memory cache or on disk.
    proxy_cache off;
    proxy_max_temp_file_size 0;

    location = /sign-in {
        limit_req zone=sg_signin burst=5 nodelay;
        proxy_pass http://127.0.0.1:8611;
    }
    location / {
        limit_req zone=sg_pages burst=40 nodelay;
        proxy_pass http://127.0.0.1:8611;
    }
}
```

If you use a port other than 443, write `proxy_set_header Host $http_host;` instead, and put the
port in `public_host`.

The proxy must start after the VPN, or its address does not exist yet. For WireGuard, add a drop-in
with `After=wg-quick@wg0.service` and `Wants=wg-quick@wg0.service` to the proxy's unit.

### 5. Check it

From a device on the VPN:

```sh
curl -sI https://console.example.test/sign-in
```

Look for `200`, a `content-security-policy` line containing `script-src 'none'`, and a
`strict-transport-security` line. Then check that a device **off** the VPN cannot connect at all.

---

## Option 3: outbound tunnel to a front door

Choose this when the manager must accept **no inbound connection**. The manager dials out to a
second machine, the *front door*. Your devices talk to the front door's HTTPS proxy, and the
requests come back down the tunnel.

```text
 phone ==VPN==> front door: nginx or Caddy ---> 127.0.0.1:8611
                                                     ^
                                  (tunnel dialed out | by the manager)
                                                     |
                manager: console 127.0.0.1:8611 -----+
```

**What this asks you to trust.** The front door decrypts the traffic. Whoever controls it can read
your cases and use a signed-in session. It still cannot execute anything, because the console
cannot. Keep it small, patched and on your VPN.

### 1. On the front door

Make an account that can do one thing:

```sh
sudo useradd --system --user-group --create-home --shell /usr/sbin/nologin spudguard-tunnel
```

`/etc/ssh/sshd_config.d/50-spudguard-tunnel.conf`:

```text
Match User spudguard-tunnel
    AuthenticationMethods publickey
    AllowTcpForwarding remote
    PermitListen 127.0.0.1:8611
    GatewayPorts no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTTY no
    ForceCommand /usr/sbin/nologin
    ClientAliveInterval 30
    ClientAliveCountMax 3
```

Check with `sudo sshd -t`, then reload SSH. The last two lines free the port about 90 seconds after
the manager drops off without saying so. Otherwise the tunnel could stay down for two hours.

If this machine's SSH says `UsePAM no`, also run `sudo usermod -p '*' spudguard-tunnel`.
`useradd --system` locks the account with `!`, and SSH then refuses even its key.

### 2. On the manager

Make an account and a key for the tunnel, and fetch the front door's host key (its address here is
`192.0.2.80`):

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin spudguard-tunnel
sudo install -d -m 0700 -o spudguard-tunnel -g spudguard-tunnel /etc/spudguard-tunnel
sudo -u spudguard-tunnel ssh-keygen -t ed25519 -N '' -C spudguard-tunnel -f /etc/spudguard-tunnel/id_ed25519
ssh-keyscan -t ed25519 192.0.2.80 | sudo -u spudguard-tunnel tee /etc/spudguard-tunnel/known_hosts
sudo ssh-keygen -lf /etc/spudguard-tunnel/known_hosts
```

Compare that last fingerprint with the one the front door prints on its **own** screen:
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Stop if they differ.

Put the manager's `/etc/spudguard-tunnel/id_ed25519.pub` in the front door's
`~spudguard-tunnel/.ssh/authorized_keys`, with this in front of it. The folder is `0700`, the file
`0600`, and both belong to that account:

```text
restrict,port-forwarding,permitlisten="127.0.0.1:8611" ssh-ed25519 AAAA... spudguard-tunnel
```

Save this on the manager as `/etc/systemd/system/spudguard-console-tunnel.service`:

```ini
[Unit]
Description=SpudGuard console: outbound tunnel to the front door
Wants=network-online.target
After=network-online.target spudguard-shadow-console.service
StartLimitIntervalSec=0

[Service]
Type=exec
User=spudguard-tunnel
Group=spudguard-tunnel
ExecStart=/usr/bin/ssh -N -T -F none \
  -i /etc/spudguard-tunnel/id_ed25519 \
  -o IdentitiesOnly=yes \
  -o BatchMode=yes \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/etc/spudguard-tunnel/known_hosts \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 \
  -o ServerAliveCountMax=3 \
  -R 127.0.0.1:8611:127.0.0.1:8611 \
  spudguard-tunnel@192.0.2.80
Restart=always
RestartSec=15s

# It may talk to the front door and to this machine's loopback, and to nothing else.
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=192.0.2.80
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=64M
TasksMax=8

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now spudguard-console-tunnel.service
```

The front door is named by its address because the unit may not ask a name server.

### 3. The proxy on the front door

Use the Caddy or nginx file from [Option 2](#4-run-a-proxy) there, with the front door's VPN
address. Nothing else changes, because `127.0.0.1:8611` on the front door now leads to the
console. Set `public_host` on the manager as in
[step 3 of Option 2](#3-tell-the-console-its-name).

---

## Enroll your devices

Sign-in needs `operator_store` in `console.toml`, which
[step 4 of Getting started](GETTING-STARTED.md#step-4-open-the-console) sets up.

### 1. Make a ticket

On the manager, over SSH:

```sh
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd console-ticket \
  --config /etc/spudguard-shadow/console.toml --label "Phone" --qr
```

- `--label` names the device, in 1 to 40 characters, so you can tell it apart later.
- `--qr` also draws a code to scan. It is most useful with a `public_host`: without one, the code
  holds the loopback address, which only a computer with the tunnel open can reach.

### 2. Sign in

Scan the code, or type the address. Then type or paste the ticket, the 43 characters on the last
line. It works once, within ten minutes.

> **Why is the ticket not in the QR code?** Because the ticket is the secret. A code holding it
> would let anyone who photographed your screen, or saw a screenshot or a shared terminal, sign in
> as you. A ticket inside a web address would also be left behind in browser history and proxy
> logs. So the code holds only the address of the sign-in page, which is no secret, and you carry
> the ticket across yourself.

### 3. Put it on your home screen

**iPhone and iPad (Safari).** Order matters: **add it first, then sign in inside it.**

1. Open `https://console.example.test/` in Safari.
2. Tap **Share**, then **Add to Home Screen**, then **Add**.
3. Open SpudGuard **from its new icon**.
4. Make a ticket, and sign in **there**.

A web app on the iOS home screen keeps its own cookies, apart from Safari's. If you sign in with
Safari first, the icon can still ask you to sign in, and you need a second ticket.

**Android (Chrome).** Open the address and sign in. Then tap **⋮**, **Add to Home screen**, and
**Install** if it offers it. Chrome and the icon share one sign-in.

**Desktop.** A bookmark is enough. Chrome and Edge can also install the page as an app.

### 4. See and remove devices

Open **Settings** (`/settings`) and look for **Sign-in on this device**. It shows until when this
device may look and answer. Under it, **Signed-in devices** lists each one by its label, with how
and when it signed in.

| To | Do this |
|---|---|
| End this device's sign-in | **Sign out**, or **Sign out this device** |
| End one other device's | **Sign out this device: NAME**, beside it. You must have signed in within the last 14 days. |
| End all of them | **Sign out everywhere** |

### Lost your phone?

Run this from any computer that can reach the manager. It ends **every** sign-in at once:

```sh
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd console-sign-out-everywhere \
  --config /etc/spudguard-shadow/console.toml
```

Then remove the phone from your VPN, and sign your other devices in again. If the phone also held
your authenticator app, see *Printed recovery list* in [Approval methods](APPROVAL-METHODS.md).

---

## Settings and sensitive operations

A sign-in ticket QR contains the page address. An **admin TOTP enrollment QR contains a secret**.
Never include either sign-in screen, an enrollment sheet, a model device code or a case in a public screenshot.
Unlock only on your own device, check the result of the request, lock again and sign out if the device is shared.

Use `/models` to inspect available model controls. Device sign-in requires provider configuration.
PKCE and the full 38-provider picker are not offered by this console build. A Line 3
external agent test can contact a third party. Check the destination first.
On `/playbooks` preview a pack and review its diff. On `/backups` distinguish a read-only
verification from a restore drill. A sanitized case download may still carry linkable identifiers.

Away and Maintenance are announcements. A routine draft still needs human review. The Add a Sensor
sheet does not enroll a machine by itself. Use UTC for quiet hours and verify notification receipt on
the intended device. See [optional controls and black-box inspection](CONFIGURATION.md).

## Your 60-second daily routine

1. **Today** (`/`). Read the top line. If it says the health record is stale, fix that first:
   nothing else on the page is current. Then read **Waiting for you**.
2. **Needs you** (`/needs-you`). Open each entry. An empty list means nothing is waiting. A `?`
   in place of the number means the console **cannot tell**, which is not the same.
3. **Mark one case right or wrong.** Open it from **Cases** (`/case-list`), and under *Was this
   right?* choose **This was right** or **This was wrong**.

That is the whole routine on a quiet day. When you have longer:

| Page | Look for |
|---|---|
| **Daily Brief** (`/brief`) | Yesterday in plain words: what needed a person, what happened, what is overdue |
| **Machines** (`/machines`) | A sensor that has gone silent, or reports a fault |
| **Inputs** (`/source`) | How far behind each input is. It should be near zero. |
| **Network** (`/network`) | New devices, unusual destinations, and how much traffic was not kept in detail |
| **Readiness** (`/readiness`) | Whether an action could be put to you at all, and whether an incident is really over |
| **Notifications** (`/notifications`) | Messages that did not go out. *Sent* means the service took it, never that your phone showed it. |

**A page says 404?** Two of these appear only once you set them up in
[step 6 of Getting started](GETTING-STARTED.md#step-6-add-optional-layers): `/network` needs
[daily network summaries](GETTING-STARTED.md#daily-network-summaries), and `/readiness` needs a
[report](GETTING-STARTED.md#2-console-reports). `/brief` and `/machines` are new in 1.0.0.

### What your answers do

They tell the manager how well it judged. A "wrong" saying the case needed you always counts
against letting the manager close that kind by itself. No answer approves, closes or blocks
anything.

## Approving a real action

**Qualification hold.** Stage A3 needs a physical FIDO2 key. Stage A4 needs a disposable guest on
an isolated network and a rehearsed recovery path. A phone sign-in or admin unlock proves neither.
Phone passkeys remain a preview. Do not perform a drill on an operational machine.


**The console cannot approve anything, on purpose.** A stolen phone session or a bug in a web page
must not be able to cut a machine off your network. Approval happens outside it, in a root
terminal on the machine that would carry the action out:

```sh
/usr/local/libexec/spudguard/sg-verify --lease request-activate TARGET_ID 120
/usr/local/libexec/spudguard/sg-verify --lease lease-status
/usr/local/libexec/spudguard/sg-verify --lease request-renew 120
/usr/local/libexec/spudguard/sg-verify --lease request-release
```

`request-activate` shows exactly what you are approving: the target, the action and how long. You
have 90 seconds to enter your phone code or sign with your key. `120` is the lease in seconds, and
the action undoes itself when it ends.

This works only on a machine you have installed and qualified for containment, which is opt-in. See
[step 6 of Getting started](GETTING-STARTED.md#6-approvals-and-containment) and
[Approval methods](APPROVAL-METHODS.md).

## When it does not work

| You see | Why | Do this |
|---|---|---|
| **400**, an empty page | The console was called by a name it does not know | Use `127.0.0.1`, not `localhost`, and the same port on both ends. With a proxy, match `public_host` exactly and pass `Host` through. |
| **401** | Sign-in is not set up | Set `operator_store` in `console.toml` and restart the console |
| `origin_refused` when you send a form | The form did not arrive as a same-origin request: the proxy dropped or changed `Origin`, or changed `Sec-Fetch-Site` | Use one of the proxy files above as it is |
| **Too many sign-in tries** | More than ten in a minute | Wait a minute, then make a new ticket |
| The ticket is refused | It was used, is over ten minutes old, or the characters are wrong | Make a new one |
| You are asked to sign in again | Your sign-in is over 14 days old | Make a new ticket. |
| The home-screen icon asks you to sign in | iOS keeps its cookies apart from Safari's | Sign in inside the icon |
| **502** from the proxy | The console or the tunnel is down | `systemctl status spudguard-shadow-console.service` |
| **Store busy** | The manager was writing | Reload |
