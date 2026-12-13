# Getting started with SpudGuard

From nothing to a working v1.0.0 system on your own network. This guide is for someone who runs a
small home lab and is comfortable with a Linux terminal. No security background is needed.

> **Before you rely on it**
>
> - SpudGuard **has not had an independent security audit**. Keep your existing protection, and
>   use SpudGuard only on a network you own or administer.
> - It **watches and reports**. Containment, the part that changes your network, stays off until
>   you install and qualify it separately ([step 6](#6-approvals-and-containment)).
> - Only want a look? The [60-second demo](../../README.md#1-look-around-first-60-seconds) needs no setup.

| Step | What you get |
|---|---|
| [1. Get SpudGuard](#step-1-get-spudguard) | Verified programs on the manager |
| [2. Describe your site](#step-2-describe-your-site) | Your private site file |
| [3. Start the manager and gateway](#step-3-start-the-manager-and-gateway) | The two core services |
| [4. Open the console](#step-4-open-the-console) | The pages, on your own device |
| [5. Add your first sensor](#step-5-add-your-first-sensor) | One machine being watched |
| [6. Add optional layers](#step-6-add-optional-layers) | Flows, reports, phone, AI, backups |
| [7. The first week](#step-7-the-first-week) | A system tuned to your home |

## What you need

- **An always-on Linux machine, the manager**, with systemd. 2 cores, 2 GB of memory and a 32 GB
  SSD suit a small lab. See [Recommendations](RECOMMENDATIONS.md#hardware).
- **A Linux machine to watch.**
- **About two hours** for steps 1 to 5. Step 6 can wait for another day.

No cloud account, subscription or graphics card.

![How sensor data reaches the manager](../assets/architecture.svg)

### How to read the commands

- Unless a step says otherwise, run commands **on the manager, in a root shell** (`sudo -i`).
- **Replace every example value.** `192.0.2.10` stands for your manager's address, and anything
  ending in `example.test` for a name you choose.

---

<a id="install-a-one-machine-pilot"></a>

## Step 1: Get SpudGuard

Choose **A** or **B**, then do **C**.

### A. Use the release (glibc 2.39 or newer)

Check the machine first:

```sh
uname -m                  # x86_64 or aarch64
ldd --version | head -1   # 2.39 or newer: Ubuntu 24.04 or 26.04, or Debian 13
```

Use signed bundles only when available. In a fresh download directory, follow the
[signature and exact-file checksum procedure](../../README.md#verified-release-install)
as an ordinary user. Establish trust in the signing key independently. Stop on any
failure. From the same shell, after verification, extract into a new directory.

```sh
bundle=$(mktemp -d)
tar -xzf "$archive" --no-same-owner -C "$bundle"
SPUD_BIN="$bundle/spudguard-v1.0.0-$target/bin"
test -x "$SPUD_BIN/spudd"
printf '%s\n' "$SPUD_BIN"
```

Use the full bundle for this guide. A sensor-only archive lacks the manager. The full bundle also
holds every service file in `units/` and the example files in `config/`, so this guide needs no
source checkout.
When the release also offers the signed installer toolkit, the
[guided Linux install](LINUX-INSTALL.md) can stage the programs, accounts and disabled units for
you. Its `verify_release_tarball.sh` performs the same signature and single-row checksum check.

### B. Build from source

You need Rust 1.99 or newer. Do this as your ordinary user:

```sh
# From the root of the verified v1.0.0 checkout
cd rust
cargo build --workspace --release --locked
```

### C. Install the programs

This guide takes programs from `SPUD_BIN`, service files from `SPUD_UNITS` and examples from
`SPUD_CONFIG`. In a root shell, set all three for the way you chose. Check the directories and
their ownership before installing.

**From the verified release bundle (A).** Everything is in the bundle. If `sudo -i` opened a new
shell, set `bundle` and `target` again to the values from A.

```sh
SPUD_BIN="$bundle/spudguard-v1.0.0-$target/bin"
SPUD_UNITS="$bundle/spudguard-v1.0.0-$target/units"
SPUD_CONFIG="$bundle/spudguard-v1.0.0-$target/config"
```

**From source (B).** Set `SPUD_SRC` to the absolute root of the verified checkout. Each crate keeps
its own service files, so gather them into one private folder:

```sh
SPUD_BIN="$SPUD_SRC/rust/target/release"
SPUD_CONFIG="$SPUD_SRC/rust"
SPUD_UNITS=$(mktemp -d)
cp "$SPUD_SRC"/rust/crates/*/units/* "$SPUD_UNITS"/
```

Then install:

```sh
test -x "$SPUD_BIN/spudd" && test -f "$SPUD_UNITS/spudguard-shadow.service" \
  && test -f "$SPUD_CONFIG/console.example.toml" || exit 1
install -d -m 0755 /usr/local/libexec/spudguard /opt/spudguard/build
for p in spudd spudctl spud-flowd; do
  install -o root -g root -m 0755 "$SPUD_BIN/$p" /usr/local/libexec/spudguard/
done
install -o root -g root -m 0755 "$SPUD_BIN/spud-agent" /opt/spudguard/build/
install -o root -g root -m 0644 "$SPUD_UNITS/spud-agent.service" /opt/spudguard/build/
ln -s /usr/local/libexec/spudguard/spudctl /usr/local/sbin/spudctl
sha256sum /usr/local/libexec/spudguard/* /opt/spudguard/build/*
```

Keep those hashes: they are how you later prove what is running. Nothing is running yet.

`SPUD_BIN`, `SPUD_UNITS` and `SPUD_CONFIG` last only as long as this shell. Set them again if you
open a new one.

---

## Step 2: Describe your site

The **site file** says which machines and networks are yours. It is private, so keep it out of
version control, bug reports and backups you share.

```sh
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin spudguard-shadow
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin spudguard-gateway
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /etc/spudguard-shadow
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/site.toml
```

Put this in `/etc/spudguard-shadow/site.toml`. It is enough to start:

```toml
schema = 1

[collector]
id = "collector.example.test"
manager = "manager.example.test"

# Records from your sensors. "shadow" decides and records, but opens no cases yet.
[feeds.agents]
path = "/var/lib/spudguard-gateway-export/export.jsonl"
ack = "/var/lib/spudguard-shadow-ack/consumer-ack.json"
cases = "shadow"
```

[`rust/site.example.toml`](../../rust/site.example.toml) shows every section. Copy across only what
you understand, as you need it.

- **It is strict.** One unknown key or malformed address, and the manager refuses to start. Write
  `192.0.2.10`, never `192.0.2.010`.
- **The modes matter.** `0700` on the folder and `0600` on the file, or it is refused.
- **It grants nothing.** It labels evidence and says what is routine. Nothing in it lets SpudGuard
  do more.
- **Empty is safe.** What you have not described goes to review.

---

## Step 3: Start the manager and gateway

The two run as separate accounts. The gateway accepts sensors and passes their records to the
manager through two folders, each written by one side only.

### 1. Create the folders

```sh
install -d -o spudguard-gateway -g spudguard-shadow  -m 2750 /var/lib/spudguard-gateway-export
install -d -o spudguard-shadow  -g spudguard-gateway -m 2750 /var/lib/spudguard-shadow-ack
install -d -m 0755 /etc/spudguard /etc/spudguard/pki /etc/spudguard/gateway-registry
install -d -m 0700 /etc/spudguard/gateway-registry/private
```

### 2. Create your certificate authority

It signs the certificate of the gateway and of every sensor.

```sh
install -d -m 0700 /var/lib/spudctl-pki
spudctl pki init --dir /var/lib/spudctl-pki --name lab --apply
```

> **Guard this folder.** Whoever holds `/var/lib/spudctl-pki/ca.key` can enroll a machine. Keep an
> encrypted copy offline. This guide uses root, which suits a one-person lab. If other people or
> any automation, an AI assistant included, have root here, give it to a dedicated account instead:
> see [Fleet](../../rust/crates/spudctl/FLEET.md#who-holds-the-keys).

### 3. Give the gateway a certificate

```sh
umask 077
cd /etc/spudguard/pki
openssl genpkey -algorithm ed25519 -out gateway.key
openssl req -new -key gateway.key -subj /CN=spudguard-gateway -out /root/gateway.csr
spudctl pki issue --dir /var/lib/spudctl-pki --name gateway --kind gateway \
  --server-name gateway.example.test --request /root/gateway.csr --apply
chown spudguard-gateway:spudguard-gateway gateway.key
install -m 0644 /var/lib/spudctl-pki/issued/gateway.pem gateway.pem
install -m 0644 /var/lib/spudctl-pki/ca.pem ca.pem
umask 022
```

### 4. Configure the gateway

Find the manager account's number with `id -u spudguard-shadow`, then create the file:

```sh
install -o root -g spudguard-gateway -m 0640 /dev/null /etc/spudguard/gateway.toml
```

```toml
# /etc/spudguard/gateway.toml
state_dir = "/var/lib/spudguard-gateway"
registry_dir = "/etc/spudguard/gateway-registry"
listen = "192.0.2.10:8443"            # this machine's LAN address. Never a public one.
ca_file = "/etc/spudguard/pki/ca.pem"
certificate_file = "/etc/spudguard/pki/gateway.pem"
private_key_file = "/etc/spudguard/pki/gateway.key"

[consumer]
export_dir = "/var/lib/spudguard-gateway-export"
ack_file = "/var/lib/spudguard-shadow-ack/consumer-ack.json"
uid = 990                             # the number you just found
```

### 5. Say which alerts the manager follows

**If you run Wazuh**, use its alert file, and let the manager read it:

```sh
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/source
echo 'ALERT_FILE=/var/ossec/logs/alerts/alerts.json' > /etc/spudguard-shadow/source
install -d -m 0755 /etc/systemd/system/spudguard-shadow.service.d
printf '[Service]\nSupplementaryGroups=wazuh\n' > /etc/systemd/system/spudguard-shadow.service.d/10-alerts.conf
```

**If you do not**, give it an empty file. Your sensors supply the events:

```sh
install -d -m 0755 /var/lib/spudguard-source
install -m 0644 /dev/null /var/lib/spudguard-source/alerts.json
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/source
echo 'ALERT_FILE=/var/lib/spudguard-source/alerts.json' > /etc/spudguard-shadow/source
```

### 6. Install the services and start them

The shipped units deny almost everything. These drop-ins allow exactly what is needed:

```sh
cd /etc/systemd/system
install -m 0644 "$SPUD_UNITS"/spudguard-shadow.service .
install -m 0644 "$SPUD_UNITS"/spudguard-gateway.service .
install -d -m 0755 spudguard-shadow.service.d spudguard-gateway.service.d
printf '[Service]\nReadWritePaths=/var/lib/spudguard-shadow-ack\n'     > spudguard-shadow.service.d/20-ack.conf
printf '[Service]\nReadWritePaths=/var/lib/spudguard-gateway-export\n' > spudguard-gateway.service.d/20-export.conf
printf '[Service]\nIPAddressAllow=192.0.2.10\n'                        > spudguard-gateway.service.d/10-address.conf
systemctl daemon-reload
systemctl start spudguard-gateway.service spudguard-shadow.service
```

The last drop-in lists who may reach the gateway. Step 5 adds each sensor to it.

### 7. Check

```sh
systemctl --no-pager status spudguard-gateway.service spudguard-shadow.service
python3 -m json.tool /var/lib/spudguard-shadow/shadow-manager-1/health.json | less
```

Both must be `active (running)`. In the health record, which is rewritten about every 30 seconds:

| Field | Should be |
|---|---|
| `publication`, `model`, `execution` | `none`: it sends, asks and changes nothing |
| `source.bytes_behind` | falling to 0 |
| `last_error`, `last_upkeep_error` | `null` |

If it did not start, the journal names the reason:
`journalctl -u spudguard-shadow.service -n 20`. Once both look right, make them start at boot:

```sh
systemctl enable spudguard-gateway.service spudguard-shadow.service
```

More detail: [manager](../../rust/crates/spudd/SHADOW-INSTALL.md) and
[gateway](../../rust/crates/spudd/GATEWAY-INSTALL.md).

---

## Step 4: Open the console

### 1. Configure it

```sh
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/lib/spudguard-shadow/console
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/console-token
openssl rand -hex 32 > /etc/spudguard-shadow/console-token
install -o spudguard-shadow -g spudguard-shadow -m 0600 \
  "$SPUD_CONFIG/console.example.toml" /etc/spudguard-shadow/console.toml
```

In `/etc/spudguard-shadow/console.toml`, change `bind` and turn on the three sign-in files:

```toml
bind = "127.0.0.1:8611"
token_file = "/etc/spudguard-shadow/console-token"
operator_store = "/var/lib/spudguard-shadow/console/operator.sqlite"
answer_inbox = "/var/lib/spudguard-shadow/console/owner-answers.sqlite"
change_inbox = "/var/lib/spudguard-shadow/console/console-changes.sqlite"
```

So that the manager hears your answers, add these to `site.toml`:

```toml
[owner_answers]
inbox = "/var/lib/spudguard-shadow/console/owner-answers.sqlite"

[console_changes]
inbox = "/var/lib/spudguard-shadow/console/console-changes.sqlite"
```

### 2. Start it

```sh
install -m 0644 "$SPUD_UNITS/spudguard-shadow-console.service" /etc/systemd/system/
systemctl daemon-reload
systemctl restart spudguard-shadow.service
systemctl enable --now spudguard-shadow-console.service
```

### 3. Sign in

On your **own computer**, open a tunnel and leave it running:

```sh
ssh -N -L 127.0.0.1:8611:127.0.0.1:8611 you@manager.example.test
```

On the manager, make a sign-in ticket. It works once, within ten minutes. `cd /` first: a root
shell starts in `/root`, which the service account cannot enter.

```sh
cd /
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd console-ticket \
  --config /etc/spudguard-shadow/console.toml --label "Laptop"
```

Open `http://127.0.0.1:8611/` (not `localhost`) and enter the ticket.

**First run.** Until all five setup steps are done, the Overview shows a **Finish setting up
SpudGuard (X of 5 complete)** card. It opens the guided setup at `/setup`, which **Settings**
(`/settings`) also links to. The guide walks through the five steps and marks each **Complete**,
**Next step** or **Optional** from what the console can read now:

1. Set up & unlock Admin Mode.
2. Connect your first sensor & black box.
3. Add AI review models (local or cloud).
4. Verify backups & notifications.
5. Choose Trial vs Live when ready.

The setup page only reads. Each step links to the page where you make the change.

**Admin Mode.** Settings that change what SpudGuard does need one more proof than a sign-in: an
admin key, an authenticator code, or an SSH or hardware key. Set it up as in
[Admin unlock](CONFIGURATION.md#admin-unlock). Once unlocked, Admin Mode stays on for that device
until you press **Lock admin settings now**, sign out, revoke the device, or the session expires.
A sign-in lasts 14 days, on the loopback address and on a private host name alike, and for all of
it the device may answer cases, change settings and use Admin Mode. After 14 days, sign in again.

**The easiest way: a generated admin key.** It unlocks Admin Mode from any browser, with nothing
to install. In `/etc/spudguard-shadow/console.toml`, set:

```toml
admin_key_file = "/etc/spudguard-shadow/admin/admin-key"
```

Then, in a private terminal on the manager with screen recording off:

```sh
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /etc/spudguard-shadow/admin
cd / && sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd console-admin-init --config /etc/spudguard-shadow/console.toml --admin-key --generate
systemctl restart spudguard-shadow-console.service
```

The key is shown once: keep it in a password manager. The console saves only a salted
PBKDF2-HMAC-SHA256 hash of it, in an owner-only file (mode 0600). Two other ways are optional and
can sit beside the key:

- **Authenticator app.** Set `admin_totp_file = "/etc/spudguard-shadow/admin/totp.secret"` and run
  the same command with `--totp --qr` in place of `--admin-key --generate`. The QR is a secret.
- **SSH or hardware key.** List public keys, one a line, in the file named by
  `admin_ssh_keys_file = "/etc/spudguard-shadow/admin/ssh-keys"`, and sign the challenge the
  console shows ([Windows steps](../WINDOWS-ACCESS-AND-COVERAGE.md)). The 5-minute limit is only
  for pasting that one-time signature. Once unlocked, Admin Mode stays on until you lock it or
  sign out, as above, up to the 14 days of the sign-in.

**For your phone or iPad**, build a private HTTPS route first. Then make a ticket with a code to
scan: add `--label "Phone" --qr`. **[Accessing SpudGuard from your devices](DEVICE-ACCESS.md)** has
the exact configuration, home-screen setup, and what to do if you lose your phone.

---

## Step 5: Add your first sensor

Pick one ordinary Linux machine: not your hypervisor, storage or backup server yet.

### 1. List your machines

Fleet commands reach a machine by SSH as root, from the manager's root account. Give that a key of
its own, connect once by hand to check the machine's host key, and confirm you have another way in.

```sh
install -d -m 0755 /etc/spudctl
install -d -m 0700 /var/lib/spudctl-fleet
```

```toml
# /etc/spudctl/fleet.toml (owned by root, 0600)
schema = "spudguard.fleet.v1"

[fleet]
state_dir = "/var/lib/spudctl-fleet"
pki_dir = "/var/lib/spudctl-pki"
agent_program = "/opt/spudguard/build/spud-agent"
agent_unit = "/opt/spudguard/build/spud-agent.service"

[gateway]
host = "manager"
connect = "192.0.2.10:8443"
server_name = "gateway.example.test"

[manager]
site = "/etc/spudguard-shadow/site.toml"
health = "/var/lib/spudguard-shadow/shadow-manager-1/health.json"
state = "/var/lib/spudguard-shadow/shadow-manager-1"
announce = "run"                      # spudctl runs on the manager host, so it announces changes itself

# The manager itself. The gateway entry above needs it listed.
[[machine]]
name = "manager"
reach = "local"
address = "192.0.2.10"
role = "main"
asset = "manager"
site_id = "001"
site_name = "manager.example.test"
journal = { message_text = ["sshd", "sudo", "cron", "logind"], detect = true }

# Your first sensor.
[[machine]]
name = "host1"
reach = "command"
command = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "root@host1.example.test", "/bin/sh", "-s"]
address = "192.0.2.11"
role = "endpoint"
asset = "host1"
site_id = "002"
site_name = "host1.example.test"
journal = { message_text = ["sshd", "sudo", "cron", "logind"], detect = true }
files = { detect = true }
```

`address` is the address the gateway will see. `agent_program` must match the watched machine's
processor and C library: **in a container, check inside the container.**

### 2. Preview, then add

```sh
spudctl fleet plan --list /etc/spudctl/fleet.toml --machine host1
```

That changes nothing. Read what it would install, the site-file change and any announcement it asks
for. If a firewall stands between the two machines, allow `192.0.2.11` to reach `192.0.2.10` on TCP
port 8443, and nothing more. Then:

```sh
spudctl fleet add --list /etc/spudctl/fleet.toml --machine host1 --apply
spudctl fleet status --list /etc/spudctl/fleet.toml --machine host1
```

**Without `--apply`, `add` only prints its plan.** If it stops partway, it says which step failed
and what remains. It is safe to run again.

### 3. Check delivery

In the `status` output:

- `installed_build` and `running_build` are the same, and are the hash from step 1;
- `delivered_since_start` is true, and `last_contact_age_seconds` is small;
- no source reports a failure.

And in the manager's health record, `feeds.agents.state` is `following` and
`feeds.agents.acknowledgement.state` is `written`. The gateway's own record,
`/var/lib/spudguard-gateway/health.json`, should show `devices_failing` at 0.

### Check its resource use

The budget is **32 MB of memory in total, helpers included, and half of one processor core** on
average. After it has run for an hour, on the watched machine:

```sh
# Combined RSS in bytes. Design target 32000000, including all helpers.
for p in $(cat /sys/fs/cgroup/system.slice/spud-agent.service/cgroup.procs); do
  awk '/^VmRSS/ {print $2 * 1024}' "/proc/$p/status"
done | awk '{s += $1} END {print s}'

# Processor, as a share of one core over ten minutes. At most 0.5.
a=$(systemctl show -P CPUUsageNSec spud-agent.service); sleep 600
b=$(systemctl show -P CPUUsageNSec spud-agent.service)
awk -v a="$a" -v b="$b" 'BEGIN {print (b - a) / 600e9}'
```

Over budget? Remove a source, starting with the busiest log. The unit stops a sensor that passes
the memory limit, so a tight fit shows up as restarts. A sensor that records a Black Box may use up
to a 40,000,000-byte working ceiling, but only with a measured reason for each case over the
32,000,000-byte target. The half core does not change. **Machines** shows each sensor's own
reported use beside its planned budget. A planned budget changes no service limit: see
[Hardware and sizing](../runbooks/HARDWARE-AND-SIZING.md).

### 4. Start it at boot

The fleet tool leaves this to you. Once you are happy, on the watched machine:

```sh
systemctl enable spud-agent.service
```

### 5. Protect what matters most

For a **hypervisor, NAS, backup server, firewall, or name or sign-in server**, add a flag to the
entry the fleet tool made in `site.toml`, then restart the manager:

```toml
[feeds.agents.devices."<device id>"]
agent_id = "021"
name = "nas.example.test"
protected = true
```

A protected machine's cases are never closed without a person, and it is never a candidate for
containment. **Enrolling a sensor does not set this for you.** Do it before you add another one.

Later, add the rest the same way, **one at a time**. Full reference:
[Fleet](../../rust/crates/spudctl/FLEET.md).

---

## Step 6: Add optional layers

Check [optional controls](CONFIGURATION.md) before enabling a bridge. It covers the
admin unlock (Admin Mode), model and layer changes, the 38-provider catalogue and device sign-in, optional
Line 3 external agent probe, custom playbook diff and export, Away and Maintenance windows,
routine drafts, sensor setup sheets, quiet hours, test notifications, sanitized case downloads
and read-only backup verification. Each control has its own prerequisites. To name FXBot, OpenClaw
or a webhook as the advisory Line 3 external agent, follow the [FXBot integration guide](../FXBOT-INTEGRATION.md).

For the [flight recorder](CONFIGURATION.md#inspect-a-black-box), start with reported capacity and a
manual random sample. The automatic quiet-day trigger is opt-in and off by default. The console
receipt is pending live integration.

The console can pull and search black boxes too, one machine at a time. Set
`allow_blackbox_spot_audit = true` in both the console's file and the site's `[console_changes]`,
and point the console's `blackbox_pull_inbox_dir` at the gateway's pull inbox. Then, after an
admin unlock:

- **Per-machine pull.** On **Machines** (`/machines#black-boxes`), choose a machine and a window
  of 5 to 60 minutes, then press **Pull selected black box**.
- **Black-box search.** The **Black-box pulls** page (`/machines/blackbox`) lists the newest pulls
  and searches what they brought back. The search is read-only and bounded: it looks at no more
  than the newest 2,000 pulled records. It shows each record only as a short summary, and anything
  that looks like a secret or credential is replaced by `[redacted]`.

While admin settings are locked, nothing a sensor recorded is shown.

**Model providers (Provider Studio).** The **Model providers** panel on **AI & Models**
(`/models#provider-studio`) lists every provider in the manager's catalogue, with sign-in, a key
check and its model list. Set `allow_external_models = true` both under `[console_changes]` in
`site.toml` and in `console.toml`, then add to `console.toml`:

```toml
allow_provider_studio = true
oauth_providers_file = "/etc/spudguard-shadow/oauth-providers.toml"
```

Both files also need the same `model_keys_dir`. `spudguard-shadow-console.service` permits
loopback traffic only, so the console cannot reach a provider until you explicitly permit
outbound HTTPS for it. What a cloud model is asked then leaves your network.

**Calls per hour.** Each model line's hourly budget can be changed after an admin unlock, on
**AI & Models** (`/models`) and in **Settings** (`/settings`): up to 3,600 calls an hour for Line 1,
Line 2 and the big model, and up to 600 an hour for an external Line 3 advisor such as FXBot. The
number in `site.toml` is where a line starts, not a ceiling, and the manager checks every change
again. Lower it any time to protect an API bill or a busy GPU.

**1-tap rulings on Needs you.** Signed in, open **Needs you** (`/needs-you`) and rule on a case
with one tap: **Safe / Routine**, **Needs a look** or **Suspicious**. Each ruling goes to the
answer inbox. To let Line 3 help, add `allow_line3_auto_decide = true` to `console.toml` (it needs
`operator_store` and `answer_inbox`): **Ask Line 3 (Auto-decide)** then asks about one case at a
time, up to 240 an hour, and **Line 3 decided & why** shows its ruling and reasons at the top of the
page. With your own model as Line 3, its newest reading of the case is used and the console calls no
model; with an external advisor, the advisor is asked whether it agrees with Line 2 and is sent that
one case: up to 2,400 characters per summary with the event, the sensor's evidence, nearby network
records, the playbook's facts and the Line 1 and Line 2 readings, with only secrets masked. The
ruling is recorded as advice and never acted on.

**Network evidence and offline IP location.** Each case page has a **Network & connection
evidence** fold: connected addresses with their scope and region, ports and usual services,
direction, bytes and packets, connection state and the owning process, each address linked to
`/traffic?ip=…`. The owning process comes from Linux audit records, and from `/proc` only for
processes the sensor's account may read under its hardened systemd unit. This works with no setting and no lookup. To add country, region, city and AS, put
your own MaxMind or DB-IP `.mmdb` files (City or Country, and ASN) in a folder and name it with
`dir` under `[geoip]` in `site.toml` (or `geoip_dir` in `console.toml`). The files are read locally,
and **Settings → Inputs** shows what was found.

**Network host quarantine.** Off by default. With `allow_quarantine_actions = true` in
`console.toml`, the **Actions & Quarantine** settings offer Trial, Learning and Live modes, the
**Emergency stop**, network hosts (UniFi, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, Linux
`nftables` and a signed HMAC webhook) with **Test connection**, the per-host allowlist and four
action playbooks, each change under a live Admin Mode unlock. A fresh site is in **Trial** with an
**empty allowlist**, so nothing can be quarantined. Read
[Network host quarantine](../NETWORK-HOST-QUARANTINE.md) before you add a host, and run in
**Learning** against your own router or hypervisor before you choose **Live**.

**Share a case.** With `allow_case_export = true` in `console.toml` and
`allow_console_exports_and_verify` under `[console_changes]` in `site.toml`, a case page offers
**Prepare a case for sharing**: a scrubbed `spudguard.community-case.v1` preview to read line by
line, then **Download .json** or **Download .md**. **Community batch share** on the case list
exports 1 to 5,000 cases as one sanitized `spudguard.community-case-batch.v1` `.jsonl` file with
one salt per batch, previewed before you download it. Nothing is uploaded.
[Share sanitized cases](../COMMUNITY-CASES.md)

You have a working system. **Turn on [backups](#5-backups) first**: they protect everything else,
and the console reports need them. Then add whichever of the rest you want, in this order, **a day
or so apart**, so that you can tell what caused any change.

### 1. Router flow records

Shows devices that cannot run a sensor. Set your router to send **IPFIX or NetFlow v9** to
`192.0.2.10`, UDP port 2055. Flow export has no password, so keep it on a trusted network.

```sh
useradd --system --user-group --home-dir /var/lib/spud-flow --no-create-home --shell /usr/sbin/nologin spud-flow
install -d -o root -g spud-flow -m 0750 /etc/spud-flow
install -d -o spud-flow -g spud-flow -m 0700 /var/lib/spud-flow
install -d -o spud-flow -g spudguard-shadow -m 2750 /var/lib/spud-flow-out
install -o root -g spud-flow -m 0640 /dev/null /etc/spud-flow/flowd.json
```

In `/etc/spud-flow/flowd.json`, with your router at `192.0.2.1`:

```json
{
  "flow": {
    "bind": "192.0.2.10:2055",
    "allowed_exporters": ["192.0.2.1/32"],
    "listener_id": 1
  },
  "site": {
    "gateway_addresses": ["192.0.2.1"],
    "admins": ["192.0.2.10"],
    "network": [
      { "name": "Trusted LAN", "cidr": "192.0.2.0/25" },
      { "name": "IoT", "cidr": "203.0.113.0/25", "untrusted": true }
    ]
  },
  "shared_output_dir": "/var/lib/spud-flow-out",
  "alerts": "/var/lib/spud-flow-out/alerts.jsonl",
  "records": "/var/lib/spud-flow/records.jsonl",
  "health": "/var/lib/spud-flow/health.json",
  "health_interval_secs": 30,
  "state": "/var/lib/spud-flow/detector-state.json",
  "state_interval_secs": 300,
  "state_max_age_secs": 604800,
  "max_record_file_bytes": 67108864,
  "keep_rotated_files": 4
}
```

Check it, then start it:

```sh
cd /etc/systemd/system
install -m 0644 "$SPUD_UNITS/spud-flowd.service" .
install -d -m 0755 spud-flowd.service.d
printf '[Service]\nIPAddressAllow=192.0.2.1\nReadWritePaths=/var/lib/spud-flow-out\n' > spud-flowd.service.d/10-site.conf
systemctl daemon-reload
cd /
sudo -u spud-flow /usr/local/libexec/spudguard/spud-flowd --config /etc/spud-flow/flowd.json --check
systemctl start spud-flowd.service
```

`--check` must end with `config_ok`. Then tell the manager, by adding this to `site.toml` and
restarting it:

```toml
[feeds.flow]
path = "/var/lib/spud-flow-out/alerts.jsonl"
```

The unit cannot be enabled as shipped, on purpose. Once you trust it, add your own
`[Install]` drop-in with `WantedBy=multi-user.target`, and enable it.

#### Daily network summaries

The optional `spud-network-summary` program is separate from the flow receiver. If your
archive lacks it, build it as an ordinary user from the matching verified `rust/` directory
with `cargo build --release --locked -p spud-flow --bin spud-network-summary`.
Install the resulting `target/release/spud-network-summary` alongside `spud-flowd` before
configuring this job. Skip this section if the program is unavailable.

These fill the console's **Network** page. Leave them until the collector has run well for a few
days: they cost memory and disk, so measure before and after. The summary needs a **small
filesystem of its own**, so that it can never fill the disk your alerts use. Mount one (512 MB is
plenty) at `/var/lib/spud-flow-summary`, make it `0700` and owned by `spud-flow`, and add it to the
`ReadWritePaths=` line above. Then add this to `flowd.json`:

```json
"conversation_summary": {
  "path": "/var/lib/spud-flow-summary/summary.jsonl",
  "max_keys_per_slot": 256
}
```

Run `--check` again: it refuses a shared filesystem. Restart the collector.
[Choosing `max_keys_per_slot`](RECOMMENDATIONS.md#how-much-detail-to-keep-max_keys_per_slot) says
when to raise it.

No timer for the report is shipped. Save this as `/usr/local/sbin/spudguard-network-day` (root,
`0755`), and run it daily at about 00:30 **UTC** from cron or a timer:

```bash
#!/usr/bin/env bash
# Writes yesterday's network summary (UTC) where the console reads it.
# If any step fails, or the summary is empty, the console keeps the one it has.
set -euo pipefail
umask 077
day=$(date -u -d yesterday +%F)
out=/var/lib/spud-flow/network-day.json
dir=/var/lib/spudguard-shadow-reports/network

runuser -u spud-flow -- /usr/local/libexec/spudguard/spud-network-summary \
  --flowd-config /etc/spud-flow/flowd.json \
  --summary /var/lib/spud-flow-summary/summary.jsonl --output "$out"

# Read all of it into a private file first, and go on only if that worked.
staged=$(mktemp)
trap 'rm -f "$staged"' EXIT
runuser -u spud-flow -- cat "$out" > "$staged"
[ -s "$staged" ]
runuser -u spudguard-shadow -- sh -euc '
  umask 077
  cat > "$1/.new"
  [ -s "$1/.new" ]
  mv "$1/.new" "$1/$2.json"
' sh "$dir" "$day" < "$staged"
```

Make the folder, then add `network_summary_dir` to `console.toml` and restart the console:

```sh
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/lib/spudguard-shadow-reports /var/lib/spudguard-shadow-reports/network
```

```toml
network_summary_dir = "/var/lib/spudguard-shadow-reports/network"
```

More: [flow collector](../../rust/crates/spud-flow/FLOWD-INSTALL.md).

### 2. Console reports

Timers refresh three report pages. The custody report reads your [daily backup](#5-backups), so
that has to be running already.

```sh
cd "$SPUD_UNITS"
install -m 0644 spudguard-*-refresh.service spudguard-*-refresh.timer \
  spudguard-report-refresh-failed@.service /etc/systemd/system/
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/lib/spudguard-shadow-backup-evidence
systemctl daemon-reload
systemctl enable --now spudguard-backup-posture-refresh.timer \
  spudguard-custody-audit-refresh.timer spudguard-notification-backlog-refresh.timer
```

Add to `console.toml`, and restart the console:

```toml
backup_posture_input = "/var/lib/spudguard-shadow-reports/backup-posture.json"
case_custody_audit_input = "/var/lib/spudguard-shadow-reports/custody-audit.json"
notification_backlog_input = "/var/lib/spudguard-shadow-reports/notification-backlog.json"
action_readiness_input = "/var/lib/spudguard-shadow-reports/action-readiness.json"
recovery_checklist_input = "/var/lib/spudguard-shadow-reports/recovery-checklist.json"
```

| Page | Says | Refreshed |
|---|---|---|
| `/backups/posture` | Whether your backups are recent, checked and restorable | Every 6 hours |
| `/custody` | Whether the stored cases are whole | Daily |
| `/notifications/backlog` | Where each phone message stands | Every 15 minutes |
| `/readiness` | Whether an action could be put to you, and whether an incident is over | By hand |

- **The backup report fails until you give it evidence**, on purpose: nothing yet proves a restore.
- **Readiness has no timer**, because it depends on facts a person checked. You make it with
  `spudctl readiness-check` and `spudctl recovery-check`, and each refuses to replace a file that
  is already there. A missing file is simply said on the page.

What each one needs: [operator checks](../../rust/crates/spudctl/OPERATOR-CHECKS.md).

### 3. Phone notifications

SpudGuard sends through **ntfy**. Use your own ntfy server if you can, install the ntfy app, and
subscribe it to a topic. Make the topic long and random:

```sh
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/watch-topic
install -o spudguard-shadow -g spudguard-shadow -m 0600 /dev/null /etc/spudguard-shadow/watch.json
openssl rand -hex 16 > /etc/spudguard-shadow/watch-topic
```

```json
{
  "notify": {
    "server": "https://ntfy.example.test",
    "topic_file": "/etc/spudguard-shadow/watch-topic"
  },
  "state_file": "/var/lib/spudguard-shadow-watch/state.json",
  "max_age_seconds": 180,
  "repeat_seconds": 21600,
  "max_bytes_behind": 16777216,
  "daily_digest_hour": 7
}
```

That is `/etc/spudguard-shadow/watch.json`. `daily_digest_hour` is in **UTC**. The checker may
reach nothing until you allow your ntfy server's address, here `198.51.100.20`:

```sh
cd /etc/systemd/system
install -m 0644 "$SPUD_UNITS"/spudguard-shadow-watch.service .
install -m 0644 "$SPUD_UNITS"/spudguard-shadow-watch.timer .
install -d -m 0755 spudguard-shadow-watch.service.d
printf '[Service]\nIPAddressAllow=198.51.100.20\n' > spudguard-shadow-watch.service.d/10-ntfy.conf
systemctl daemon-reload
```

If your name server is on another machine, allow its address too. Run the checker once, so that
its folder exists, then send a test:

```sh
systemctl start spudguard-shadow-watch.service
cd /
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd watch-health \
  --health /var/lib/spudguard-shadow/shadow-manager-1/health.json \
  --config /etc/spudguard-shadow/watch.json --test-message
systemctl enable --now spudguard-shadow-watch.timer
```

Wait for it on your phone, locked and off your Wi-Fi. *Sent* means the server accepted the message,
**never** that the phone showed it.

That test ran outside the service, so `IPAddressAllow=` did not apply to it. Check the service
itself after the timer has run, and again after your first daily brief is due, because it connects
only when it has something to say:

```sh
journalctl -u spudguard-shadow-watch.service -n 20
```

If it says `watch_publication_failed`, the drop-in is missing your ntfy server's address or your name server's.

This gives you the daily brief, and a warning when SpudGuard itself stops. A message for each new
case is a separate choice: see
[live publication](../../rust/crates/spudd/SHADOW-INSTALL.md#explicit-live-publication-opt-in).

### 4. Local AI reviewer

Optional. It adds a plain-language explanation to a case, and decides nothing. Everything else
works without it. This section sets up **one investigator**: one model profile that reviews
cases. [Which model?](RECOMMENDATIONS.md#optional-a-local-ai-model) is advice on choosing one.
The steps below are the instructions.

#### Before the first call

Do all four before the manager asks the model anything.

1. **Run a model server**, on the manager or on another machine you trust.
2. **Write your own copy of
   [`models.toml`](../../rust/crates/spud-ai/config/models.toml)** with exactly one profile for
   the `investigate` role, and list only that `id` under `[fallback]`. The shipped file already
   names an investigator. Replace it rather than adding yours in front: two listed investigators
   are refused with `advice_needs_one_investigate_profile`.

   ```toml
   [fallback]
   investigate = ["local-reviewer"]

   [[profiles]]
   id = "local-reviewer"
   roles = ["investigate"]
   mode = "active"
   transport = "http"
   endpoint = "http://127.0.0.1:8080/v1"
   context_tokens = 8192
   output_tokens = 640
   tokenizer = "conservative"
   prompt_format = "chat"
   constrained_json = true
   concurrency = 1
   timeout_seconds = 30
   connect_timeout_seconds = 8
   ```

   The profile's own `mode` is not the review mode. In a chain of several profiles, a `shadow`
   profile is asked alongside and its output discarded. With one investigator, use `active`.
   The site's `[review] mode`, below, decides whether anything is relied on.

   The address must be a literal loopback or private one: names and redirects are refused. Plain
   `http://` is for **loopback only**, which includes an SSH tunnel that ends on the manager. To
   reach another machine directly, do one of these:

   - use `https://`, and set `ca_file` to the certificate to trust (a PEM file owned by root);
   - or set `plain_http_on_private_network = true`, which sends case evidence **unencrypted**. It
     is refused together with `key_file`.

3. **Let the manager reach the model.** The supplied manager unit,
   `spudguard-shadow.service`, has no network at all: `PrivateNetwork=yes`, `IPAddressDeny=any`
   and `RestrictAddressFamilies=AF_UNIX`, so even the host's loopback is out of reach. This
   drop-in opens exactly one destination and starts the manager with `--models`. Replace
   `192.0.2.30` with your model server's address (write `localhost` when it runs on the manager)
   and the models path with your copy. `IPAddressDeny=any` stays in force for everything else.
   If your unit's `ExecStart` already carries other options, keep them and add `--models`.

   ```sh
   cd /etc/systemd/system
   install -d -m 0755 spudguard-shadow.service.d
   cat > spudguard-shadow.service.d/30-model.conf <<'EOF'
   [Service]
   PrivateNetwork=no
   RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
   IPAddressAllow=192.0.2.30/32
   ExecStart=
   ExecStart=/usr/local/libexec/spudguard/spudd follow --source ${ALERT_FILE} --state /var/lib/spudguard-shadow/shadow-manager-1 --site /etc/spudguard-shadow/site.toml --models /etc/spudguard-shadow/models.toml
   EOF
   systemctl daemon-reload
   systemctl restart spudguard-shadow.service
   ```

   Address filtering does not limit ports. Check the result with
   `systemctl show -p IPAddressAllow,PrivateNetwork spudguard-shadow.service`.
   [Network boundaries](CONFIGURATION.md#console-bridges-and-egress)
4. **Give it a budget.** In `site.toml`, under `[review]`, set `max_per_hour` (1 to 3,600; 0 turns
   review off). The quiet-host permit (`permit_file`) is for a model server shared with another
   system: it lets the manager call only while that system's queue is idle. On a model server of
   your own, use advice mode with `quiet_only = false` instead, below.
   [How](../../rust/crates/spudd/LIVE-ARCHITECTURE.md#model-review-inside-a-budget)

#### Then choose one mode

**Advice** — for a profile that has not been qualified. Set `mode = "advice"` under `[review]`.
For a home site whose model server serves only SpudGuard, also set `quiet_only = false`: no permit
file is then needed or read, and every other limit (the budget, the spacing, one call at a time)
stays. Keep the default `quiet_only = true`, with `permit_file` naming the `model_permit` file, only
when the model server is shared and something else writes that permit while it is idle.

```toml
[review]
mode = "advice"
quiet_only = false
max_per_hour = 60
```

`quiet_only = false` is accepted only in advice mode. The manager records the model's explanation
and shows it on the case. It decides nothing, and it is never counted as a vote. A profile that already holds a
receipt for the selected fixture set is refused here with `advice_profile_is_qualified`: use the
qualified mode for it.

**Qualified** — for a profile that has passed known cases.

1. Run `spudd qualify-model` with the manager's `--state`, `--site` and `--models`, a reviewed
   `--fixtures` set and `--qualifications FILE`. It asks each case once, within the same permit
   and budget, and writes a receipt only when every must-pass case passed. A run with `--report`
   instead gives a diagnostic report and never a receipt.
   [How](../../rust/crates/spudd/LIVE-ARCHITECTURE.md#qualifying-a-model)
2. Start the manager with `--qualifications FILE` and set `mode = "qualified"` under `[review]`.

Changing any inference setting undoes the qualification. To switch the reviewer off, set
`max_per_hour = 0` or remove `[review]`, and restart the manager. Your alerts do not change.

### 5. Backups

**Daily, on the manager:**

```sh
cd /etc/systemd/system
install -m 0644 "$SPUD_UNITS"/spudguard-shadow-backup.service .
install -m 0644 "$SPUD_UNITS"/spudguard-shadow-backup.timer .
systemctl daemon-reload
systemctl enable --now spudguard-shadow-backup.timer
systemctl start spudguard-shadow-backup.service
```

It runs at 01:15 UTC and keeps the newest 14. Check the newest, which is the last line of
`publish-order`. Do not go by the folder names: they hold the time, so a clock that was set back
puts them out of order.

```sh
cd /
live=/var/lib/spudguard-shadow-backup/live
snap=$live/snapshots/$(sudo -u spudguard-shadow tail -n 1 "$live/publish-order")
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd verify-backup --snapshot "$snap" --full; echo "exit $?"
```

`exit 0` means it is whole.

**Daily, on another machine.** It should **pull**, so that a broken manager cannot erase the copy.
On the manager, let that machine's key read the backups and do nothing else, in
`/root/.ssh/authorized_keys`:

```text
restrict,command="/usr/bin/rrsync -ro /var/lib/spudguard-shadow-backup/live" ssh-ed25519 AAAA... backup-pull
```

On the backup machine, install `spudd` as in step 1, and save this as
`/usr/local/sbin/spud-backup-pull`. Run it daily **after 02:00 UTC**, and have something tell you
when it fails:

```sh
#!/bin/sh
# Pulls SpudGuard's backups, and verifies the newest. Never replaces or deletes a backup.
set -eu
umask 077
dest=/srv/backup/spudguard
from=root@manager.example.test
mkdir -p "$dest"
# The order the snapshots were made in, newest last. Only this file is ever replaced.
rsync -t --chmod=F600 "$from:publish-order" "$dest/"
# Snapshots before objects: every object a snapshot names then exists already.
# The .staging-* and .incoming-* names are the manager's unfinished work.
for part in snapshots objects; do
  rsync -rt --ignore-existing --exclude='.staging-*' --exclude='.incoming-*' \
    --chmod=D700,F600 "$from:$part" "$dest/"
done
newest=$dest/snapshots/$(tail -n 1 "$dest/publish-order")
# Fail if the newest copy is over 30 hours old.
find "$newest/manifest.json" -mmin -1800 | grep -q .
/usr/local/libexec/spudguard/spudd verify-backup --snapshot "$newest" --full
```

**Every month, rehearse a restore.** It goes into a new folder, so it cannot touch the running
manager:

```sh
cd /
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/lib/spudguard-shadow/shadow-manager-restored
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd restore-live \
  --snapshot "$snap" --state /var/lib/spudguard-shadow/shadow-manager-restored
```

Use `$snap` from above, look at what came back, then remove that one folder.

**Also keep, encrypted and offline:** `/etc/spudguard-shadow`, `/etc/spudguard`, `/etc/spudctl` and
`/var/lib/spudctl-pki`. The daily backup does not include them.

### 6. Approvals and containment

**Off by default, and most homes can leave it off.** This section is about the separate
privileged executor, `spud-execd`. The opt-in network host quarantine on **Actions &
Quarantine**, which acts through your router, firewall or hypervisor, is described in
[Network host quarantine](../NETWORK-HOST-QUARANTINE.md). Containment isolates a suspicious
machine for a short time. Where the executor stands in v1.0.0:

| | Status |
|---|---|
| Proposing an action, and checking whether it would be safe | Works, as advice and offline reports |
| Approval with a phone code or an SSH key | Built. You qualify it on your own node. |
| Approval with a physical FIDO2 key (Stage A3) | Built. Needs **your own keys** to qualify it. |
| Isolating a test machine and undoing it (Stage A4) | Built. Needs **your own isolated test range** to qualify it. |
| `exact_undo_fix` and `collect_evidence` (Stage A4) | **Held.** Offline library helpers, behind a verified lease or Q2 hold and your hardware approval. No shipped program runs them |
| Phone passkeys | **Not available** |

It needs a Proxmox VE node, an authenticator app or keys, and a disposable guest on an isolated
test network. If you go ahead:

1. Choose how you will approve: [Approval methods](APPROVAL-METHODS.md).
2. Install the executor on one node, as the
   [install contract](../../rust/crates/spud-execd/INSTALL-CONTRACT.md) says. A document waiting
   period and readiness checks come before anything can act.
3. Prove it on the disposable guest. From a root shell on that node:

   ```sh
   /usr/local/libexec/spudguard/sg-verify --lease request-activate TARGET_ID 120
   /usr/local/libexec/spudguard/sg-verify --lease lease-status
   /usr/local/libexec/spudguard/sg-verify --lease request-renew 120
   /usr/local/libexec/spudguard/sg-verify --lease request-release
   ```

   Each request shows what you would approve, and you have 90 seconds. The isolation ends by itself
   after `120` seconds. How you answer depends on your method:

   - **Code per node:** type the phone code at the prompt.
   - **Hardware or SSH key:** run the signing line it prints on the computer that holds your key,
     and paste the result back. With two hardware keys, use the one that signs actions.
   - **Two codes:** save the request line to a file on the approver, run
     `sg-approver --sign approve FILE`, and paste the result back.

   `stage_c_sockets_disabled` means containment is not switched on there. If it says the outcome is
   **unknown**, check `lease-status` and the machine's connection before you try again.

Start with a machine you can afford to disconnect, and test your way back in first.

---

## Step 7: The first week

Stay in watch-only mode. A day-by-day plan is in the
[first-week checklist](RECOMMENDATIONS.md#first-week-checklist). The order that works:

1. **Read before you tune.** Expect noise: nothing is routine yet.
2. **Label your networks** under `[flow]`. Labels block nothing.
3. **Name your machines**, as you confirm which is which.
4. **Add `routine.*` entries last, and one at a time**, only for something you have seen and
   understand. Each one teaches SpudGuard to stop showing you something.
5. **Open cases from your sensors** when the records look right. Set `cases = "on"` under
   `[feeds.agents]`, and restart the manager.

Copy the site file before each change:

```sh
cp -p /etc/spudguard-shadow/site.toml "/etc/spudguard-shadow/site.toml.$(date +%F-%H%M)"
```

If things go quiet in a way that surprises you, put the old one back and restart the manager.

### What “on trial” and “shadow” mean, and when to change them

- **Shadow:** SpudGuard works something out and records it, but does not act on it.
- **On trial:** it runs and you can see it, but it is marked as a test. Check it before you rely on it.
- **Live** or **on:** you rely on it.

The week is a guide, not a lock. When your sensors pass the checks in
[How do I know it is working?](#how-do-i-know-it-is-working), you may switch cases and messages on
sooner. Change one thing at a time, copy the site file first, and restart the manager.

**You can switch these in v1.0.0:**

| What | Starts as | Change to | How | Check first |
|---|---|---|---|---|
| Cases from your sensors | `shadow`: decisions are recorded, no case is opened | `on` | `cases = "on"` under `[feeds.agents]` | Every machine appears in `agent_devices`, none is silent, and the records look right |
| Alert messages | `trial`: every message is marked as a test | `live` | `role = "live"` under `[publication]`, and start the manager with `--publication-config`. Without it, the manager refuses `live` at start. Use `live` only on the one manager you rely on. [Live publication](../../rust/crates/spudd/SHADOW-INSTALL.md#explicit-live-publication-opt-in) | The test message reached your locked phone |
| AI review | Off, or `mode = "advice"`: shown on the case, decides nothing | Another model, a pause, or `mode = "qualified"` | Choose or pause models on **AI & Models** (`/models`) after an admin unlock (`allow_model_changes`). Make answers count only through a [qualified profile](#4-local-ai-reviewer) | The model's explanations make sense on your own cases |

To go back, set the old value and restart the manager.

**Or switch from the console.** Set `allow_mode_switches = true` under `[console_changes]` in
`site.toml` (the default is `false`) and restart the manager. After an admin unlock, the
**Operating mode — Trial vs Live** card at `/settings#operating-mode` then offers two switches:

- **Sensor cases:** `shadow` ↔ `on`.
- **Alert notifications:** `trial` ↔ `live`.

The manager checks each switch again and takes it on its next pass, usually within a minute.
The same prerequisites apply as for the site file. Live alarms need a manager started with
`--publication-config`, and the manager refuses sensor cases where the site file sets them to
`off`. The console keeps what you switched in its own owner-only `console-modes.json` in the
manager's state. It does not rewrite `site.toml`. Without `allow_mode_switches`, the manager
refuses the switches (`mode_switches_off`), and the configuration file is the only way. The
card's **Go back to shadow (trial)** and **Go back to trial test messages** buttons undo a switch.
Auto-closing rules and the scenario playbooks' response actions are not switchable.
They stay **Watch-only in
v1.0.0**. Network host quarantine has its own **Trial**, **Learning** and **Live**
switch on **Actions & Quarantine**, only with `allow_quarantine_actions = true`: see
[Network host quarantine](../NETWORK-HOST-QUARANTINE.md).

**These stay watch-only in v1.0.0.** No setting turns them on:

| What | What it does in v1.0.0 |
|---|---|
| Closing cases without you (`[closing]`) | Trial only. Nothing is closed. The count shows what a cap would have held back. |
| Automatic response actions (`[actions]` and the [scenario playbooks](../SCENARIO-ACTION-PLAYBOOKS.md)) | Shadow only. SpudGuard records what it would do and blocks or changes nothing. The opt-in action playbooks of [network host quarantine](../NETWORK-HOST-QUARANTINE.md) are separate and start in Trial. |
| Real containment | Never automatic. It lives in the separate executor (`spud-execd`, with `sg-guardian` and `sg-approver`). You install it yourself, approve each action with an authenticator code, an SSH key or a hardware key, and qualify Stage A3 and Stage A4 first. See [Approvals and containment](#6-approvals-and-containment). |

### How do I know it is working?

| Look at | Good |
|---|---|
| **Today**, in the console | It says the health record is current |
| `health.json`: `source.bytes_behind` | Near 0 |
| `health.json`: `last_error`, `last_upkeep_error` | `null` |
| `health.json`: `agent_devices` | Every machine is listed, and none is silent |
| Gateway `health.json`: `devices_failing` | 0 |

Read yesterday's brief in the terminal:

```sh
cd /
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd daily-brief \
  --state /var/lib/spudguard-shadow/shadow-manager-1 --site /etc/spudguard-shadow/site.toml --text
```

**A quiet console is not proof that nothing happened.** Check that it is current first.

### The audit trail

Receipts and approvals are kept as a **chain**: each entry carries a fingerprint of the one before,
so a later edit shows. To check the fleet tool's, for example:

```sh
spudctl receipts-verify /var/lib/spudctl-fleet/receipts
```

A chain shows that history was edited. It does not stop someone with root from deleting it, which
is one more reason for the copy on another machine.

### When something is wrong

| You see | Likely cause | Try |
|---|---|---|
| The manager does not start | A mistake in `site.toml`, or wrong modes | `journalctl -u spudguard-shadow.service -n 20` names the field. The folder is `0700` and the file `0600`. |
| `follow_source_unavailable` | The file in `ALERT_FILE` is missing or unreadable | Create it, or fix its group |
| The gateway does not start | A certificate, key or folder has the wrong owner | Compare with step 3 |
| A sensor never delivers | Its address is not allowed | Check `10-address.conf` and any firewall between them |
| The sensor was working, then went silent | The gateway restarted on a new program, or a clock is wrong | `spudctl fleet status`, then the gateway's `health.json` |
| The sensor keeps restarting | It passes its memory limit | [Measure it](#check-its-resource-use) and remove a source |
| The console answers 400 or 403 | The address or proxy | [Device troubleshooting](DEVICE-ACCESS.md#when-it-does-not-work) |
| No phone message | The address is not allowed, or the app is asleep | Send the test message again |

### Upgrading and going back

1. **Save a matched rollback point.** Stop changes to both stores and take coordinated,
   consistent snapshots of the manager and gateway. Keep their old binaries, service drop-ins,
   configurations, registry and protected key material. The manager’s daily backup does not cover
   the gateway. Verify both copies. Never copy an open SQLite database as a lone file.
2. **Rehearse** with the *new* program. It works on a copy of your data:

   ```sh
   cd /
   install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/tmp/spud-rehearse
   sudo -u spudguard-shadow /path/to/new/spudd rehearse-upgrade \
     --state /var/lib/spudguard-shadow/shadow-manager-1 \
     --site /etc/spudguard-shadow/site.toml --scratch /var/tmp/spud-rehearse
   ```

3. **Rehearse rollback on an isolated copy.** The command above covers the manager. Separately
   restore the matching gateway state and registry with the old versions and old configuration.
   Keep the copy disconnected from live sensors and notification services. Compare enrollment,
   checkpoints, queues and the last common acknowledgement. Stop if they disagree.
4. **Upgrade together.** Replace `spudd` for the manager, gateway and console. Restart all three
   and confirm delivery and acknowledgements with one sensor before expanding. Upgrade sensors one
   at a time and check their gaps, backlog, memory and CPU.

**To go back**, stop the new services. Preserve new evidence separately. Restore the matched pair,
previous binaries and compatible settings, including the old console and gateway files. Older
builds reject unknown keys and may not read a migrated store. Reconcile any events received after
the checkpoint and confirm a fresh sensor delivery and acknowledgement before resuming.
Do not replay signed operations or replace live state with rehearsal data.

**To remove a sensor:**

```sh
spudctl fleet remove --list /etc/spudctl/fleet.toml --machine host1 --revoke            # the plan
spudctl fleet remove --list /etc/spudctl/fleet.toml --machine host1 --revoke --apply --confirm host1
```

This cannot be undone: that machine's identity is never accepted again.

## What next

- [Use it from your phone](DEVICE-ACCESS.md) · [from a Windows PC](../WINDOWS-ACCESS-AND-COVERAGE.md)
- [Operator field manual: sixteen incident runbooks and troubleshooting](../runbooks/README.md)
- [Router flow export: OPNsense, pfSense, OpenWrt, MikroTik and UniFi](../routers/ROUTER-INTEGRATIONS.md)
- [Upcoming updates](../UPCOMING-UPDATES.md) · [All documentation](../INDEX.md)
- [Connect FXBot, OpenClaw or a webhook as the advisory Line 3 external agent](../FXBOT-INTEGRATION.md)
- [Share your playbooks with the community](../SCENARIO-ACTION-PLAYBOOKS.md#share-your-playbooks)
- [Hardware, network and add-on recommendations](RECOMMENDATIONS.md)
- [What each alert suggests you do](../SCENARIO-ACTION-PLAYBOOKS.md)
- [What is built, and what is not](../SYSTEM-STATE.md)
