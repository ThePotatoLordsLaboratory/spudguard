# Install a signed SpudGuard Linux bundle

[Documentation index](../INDEX.md) · [Getting started](GETTING-STARTED.md) · [Windows access](../WINDOWS-ACCESS-AND-COVERAGE.md)

This is a first-install tool for systemd hosts. It stages disabled units and example files.
Enrollment, live configuration, opening network access and service activation are separate operator steps.
No containment program or unit is installed. A dry run tests the signed payload, without qualifying a distribution.

Use a matching x86_64 or aarch64 GNU/Linux release on Ubuntu 24.04 or 26.04, Debian 13, Arch or
Fedora with glibc 2.39 or later. Check `uname -m` and `getconf GNU_LIBC_VERSION`. You need Bash,
Python 3.10 or later, GNU coreutils, awk, OpenSSH with signature support, systemd, useradd and
nologin. HTTPS downloads also require curl. Use the release's full bundle with all three example
files and the units listed below. These instructions assume the new release includes both
redistribution documents. A complete manager and gateway walkthrough has been run on one fresh
Ubuntu 26.04 host (glibc 2.43, Python 3.14). That is one install, not a qualification of the
distribution or of the others named here.

The examples use `sudo`. **In a root shell, omit `sudo`**: minimal Debian and Proxmox hosts often
log in as root and have no `sudo` installed.

## Authenticate first

The installer toolkit lives directly in [`installer/`](../../installer/README.md) starting in `v1.2.0`: `install-spudguard.sh`, `uninstall-spudguard.sh`, `verify_release_tarball.sh`, `install_payload.py`, `allowed_signers`, and `VERSION`. It supports `--demo` (no-root loopback sample dashboard), `--guided` (interactive walkthrough), `--release v1.3.0`, `--dry-run`, `--link-spudctl`, `--with-fleet-sensor`, and `--with-update-check`. You can also follow the manual verified install from [Verified release install](../../README.md#verified-release-install) and [Getting started](GETTING-STARTED.md#a-use-the-release-glibc-239-or-newer). Get release archives and trust keys only through independently authenticated channels.
Check the publisher's release key fingerprint **and** principal through a second channel. Put just
that one authorized principal and public key in an OpenSSH allowed-signers file named
`allowed_signers`. Keep it outside the download directory. Never import a trust key from the
release being checked.

In the authenticated toolkit directory, point these variables at your chosen version and files.
Keep the archive, `SHA256SUMS` and `SHA256SUMS.sig` together under `downloads/`.

```bash
role=manager-gateway
archive="$PWD/downloads/spudguard-v1.3.0-$(uname -m)-unknown-linux-gnu.tar.gz"
trust="$PWD/installer/allowed_signers"
bash installer/install-spudguard.sh --verify-only --archive "$archive" --allowed-signers "$trust"
bash installer/install-spudguard.sh --dry-run --role "$role" --archive "$archive" --allowed-signers "$trust"
```

Stop on a nonzero exit. Verification checks the signed checksum list under `spudguard-release` and
requires a single matching archive row. Add `--identity PRINCIPAL` to require the expected principal
explicitly. The dry run also checks the host ABI floor, archive member types, names, size limits,
required documents, programs and unit adaptations. It prints the planned destinations. It does
not check the system account database, running services or existing installation paths.

To download directly, replace `--archive "$archive"` with `--url "$url"`, where `url` is the complete
HTTPS archive URL without embedded credentials, query or fragment. Its directory must serve both
checksum files. Every invocation downloads or copies into a new private temporary directory. Only
the authenticated private copy is read as a tar archive. Downloaded code is never piped into a shell.

## Choose the role

| Role | Programs installed in `/usr/local/libexec/spudguard/` | Account and unit |
|---|---|---|
| `manager-gateway` | `spudd`, `spudctl` | `spudguard-shadow` runs `spudguard-shadow.service`, `spudguard-shadow-console.service` and `spudguard-shadow-backup.service`. The backup also ships with `spudguard-shadow-backup.timer`. `spudguard-gateway` runs `spudguard-gateway.service`. |
| `sensor` | `spud-agent`, `spudctl` | `spudguard-agent` runs `spud-agent.service`. |
| `console` | `spud-console` | `spudguard-console` runs `spudguard-console.service` for offline snapshots. |

**For live browser sign-in choose `manager-gateway`.** The live `spudd console` process needs
the manager's private store. The standalone console has no access to that store. It uses its own
loopback listener, token and exported shadow directory. Keep the two listeners on different ports
if they share a machine.

The manager accounts are the ones every shipped unit, the report refresh units,
`spudguard-shadow-watch.service`, `spudctl`'s `[manager] account` default and [Getting started](GETTING-STARTED.md)
use. Nothing needs renaming.

**Sensor: choose one way per endpoint.** Either manage it centrally from the manager with
`spudctl fleet add`, which installs `/usr/local/bin/spud-agent`, or stage it on that machine
alone with `install-spudguard.sh --role sensor`, which installs
`/usr/local/libexec/spudguard/spud-agent`. Do not mix the two on the same machine.

## Stage the files

Use a fresh, protected directory for the four authenticated toolkit files. These example commands
assume that the trust file and toolkit were checked first and the destination does not yet exist.

```bash
set -euo pipefail
kit=/usr/local/libexec/spudguard-setup
sudo mkdir -m 0700 "$kit"
sudo install -o root -g root -m 0600 install-spudguard.sh uninstall-spudguard.sh \
  verify_release_tarball.sh install_payload.py "$kit/"
sudo install -o root -g root -m 0600 "$trust" "$kit/allowed_signers"
sudo bash "$kit/install-spudguard.sh" --role "$role" --archive "$archive" \
  --allowed-signers "$kit/allowed_signers"
```

The programs are root-owned 0755. The units under `/etc/systemd/system/` are 0644.
`spudctl` is installed as `/usr/local/libexec/spudguard/spudctl`, which is not on `PATH`. Call it by
that path, or link it once before running the bare `spudctl` commands in [Getting started](GETTING-STARTED.md):

```bash
sudo ln -s /usr/local/libexec/spudguard/spudctl /usr/local/sbin/spudctl
```
 The installer
reloads systemd but leaves every unit stopped and disabled. The directory
`/usr/local/share/doc/spudguard/ROLE/` holds `README.md`, `CHANGELOG.md`, `SECURITY.md`, `LICENSE`,
`THIRD-PARTY-NOTICES.md` and `THIRD-PARTY-LICENSES.txt`. There is no automatic upgrade or replacement
of existing files. The manager and sensor may share an identical, receipt-backed `spudctl`.

Keep secret files at 0600 in 0700 directories. Shared program directories and the root-owned
`/etc/spudguard` and PKI paths allow traversal. Protect every key individually. The manager's
`/var/lib/spudguard-shadow-ack` and gateway's `/var/lib/spudguard-gateway-export` use 2750. Each has
one writer and permits group reads by the other account. Neither should be world-readable.

## Configure and check

Use the matching release's [Getting started](GETTING-STARTED.md) guide and the next-step commands printed by the
installer. Its account, directory and unit names match the installed ones. Skip creation of
accounts, directories and units that are already installed. Run commands as a service account
from `/`, for example `cd / && runuser -u spudguard-shadow -- ...`: a root shell usually starts in
`/root`, which is 0700, and the service account cannot open it.

### Add the sensor program and optional parts

`--role manager-gateway` stages only `spudd` and `spudctl`. `spudctl fleet` also needs the
sensor program and its unit, and the optional `spud-flowd`, `spud-feedsd` and `spud-netsensord`
and the report refresh units are not staged either. All of them are in the full archive you
already verified. Copy them out of it; no source checkout is needed. Verify a fresh private copy
first if the archive could have changed since. For example, as root, with `archive` set as above:

```bash
set -euo pipefail
cd /
top=$(basename "$archive" .tar.gz)
tmp=$(mktemp -d)
tar -xzf "$archive" --no-same-owner -C "$tmp" "$top/bin/spud-agent" "$top/units/spud-agent.service"
install -d -m 0755 /opt/spudguard/build
install -o root -g root -m 0755 "$tmp/$top/bin/spud-agent" /opt/spudguard/build/
install -o root -g root -m 0644 "$tmp/$top/units/spud-agent.service" /opt/spudguard/build/
rm -r "$tmp"
sha256sum /opt/spudguard/build/*
```

For an optional daemon, add `"$top/bin/spud-flowd"` and `"$top/units/spud-flowd.service"`, or the
`spud-feedsd` or `spud-netsensord` pair, to the `tar` line. Install the program into
`/usr/local/libexec/spudguard/` (root, 0755) and the unit into `/etc/systemd/system/` (0644).
The report refresh units are `units/spudguard-*-refresh.*` and
`units/spudguard-report-refresh-failed@.service`. These files are not in the installer's receipt.
Removal leaves them in place.

- **Manager and gateway.** Start with the private 0600 `site.example.toml` and `console.example.toml`
  in `/etc/spudguard/examples/manager-gateway/`. Prepare `/etc/spudguard-shadow/site.toml`,
  `/etc/spudguard-shadow/source`, `/etc/spudguard/gateway.toml` and the enrolled certificates.
  The installer allows writing the two handoff directories in the supplied service sandboxes.
  The gateway still denies network traffic until you configure a narrow private allowlist.
  Use `/etc/spudguard-shadow/console.toml`, a private token, an operator store and the loopback
  port chosen in the device guide for live access. Configure and verify manager backups, copy the
  gateway store and registry separately, seal the keys separately, and rehearse restoring the pair.
- **Sensor.** Adapt `/etc/spudguard/examples/sensor/sensor.example.toml` into
  `/etc/spudguard/agent.toml`. Provision the actual certificates, private device key and pins.
  The installer prints the offline configuration check and enrollment request. Compare request
  summaries before confirming at the gateway. Fleet-based deployment is the other path, not an
  addition: it requires a matching verified sensor program and unit for each endpoint
  architecture, and installs them itself.
- **Standalone console.** Copy `/etc/spudguard/examples/console/console.example.toml` to
  `/etc/spudguard-console/console.toml`. Set a private token file in the same directory, a
  loopback bind and `shadow_dir` under `/var/lib/spudguard-console/`. Keep `operator_store`
  unset. Run the printed `--check` command before starting the service.

## Remove or recover

Inspect the preview first. Stop and disable that role's units deliberately, including timers.
A static oneshot service must be inactive. Run removal only after verifying your backups.

```bash
sudo bash "$kit/uninstall-spudguard.sh" --role "$role" --dry-run
sudo bash "$kit/uninstall-spudguard.sh" --role "$role"
```

The same operation is available as `install-spudguard.sh --uninstall`. The root-only
`/var/lib/spudguard-installer/ROLE.json` records files, hashes, service IDs and newly created data
directories. Removal refuses modified files, unsafe paths, unexpected identities and active units.
It preserves accounts, configuration, keys, evidence and backups. Binaries still needed by another
recorded role remain installed.

**Destructive option.** Only add `--purge-data` to removal if the role's local evidence, delivery
state, handoff files and local backups must be erased. Preview with `--dry-run --purge-data`
first. Purge is limited to matching installer-created role directories beneath `/var/lib` and
refuses replaced, pre-existing or mounted data trees. Keep key material in protected configuration
paths outside these data trees. External backups and `/etc` configuration stay in place.

Installation is not a system-wide transaction. A file-copy failure triggers cleanup of newly
written files. Accounts and directories can remain. Interruption, failed removal or a failed
systemd reload can leave partial changes. Inspect the receipt, files and unit state before retrying.
An uninstall cannot reverse a database migration. Use the paired rollback procedure and the older
verified release for that.
