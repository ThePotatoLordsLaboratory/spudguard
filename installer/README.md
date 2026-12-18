# SpudGuard Guided Linux Installer

Verify and stage a signed SpudGuard GNU/Linux release (`x86_64` or `aarch64`, glibc 2.39+) without piping downloaded code into a shell.

- **Always verifies first:** Checks the OpenSSH Ed25519 signature (`spudguard-release`) on `SHA256SUMS` and the single exact archive SHA-256 before reading any file inside the tarball.
- **Read-only by default:** Never enables or starts services, never overwrites existing files, and never installs `spud-execd` containment tools.
- **No root needed to preview or run the demo.**

## Toolkit files

| File | Purpose |
|---|---|
| [`install-spudguard.sh`](install-spudguard.sh) | Main entrypoint (demo, verify, dry-run, guided walkthrough, or root install) |
| [`uninstall-spudguard.sh`](uninstall-spudguard.sh) | Receipt-checked removal of unchanged files for one role (preserves data by default) |
| [`verify_release_tarball.sh`](verify_release_tarball.sh) | Standalone offline OpenSSH signature + SHA-256 verifier |
| [`install_payload.py`](install_payload.py) | Python 3.10+ stdlib payload validator, unit adapter, and stager |
| [`allowed_signers`](allowed_signers) | Pinned official SpudGuard release public key (`SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4`) |
| [`VERSION`](VERSION) | Default release version tag (`v1.2.0`) |

Cross-check the key fingerprint in `allowed_signers` before running:

```bash
awk '{print $3, $4}' installer/allowed_signers | ssh-keygen -lf -
# Expected: 256 SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4 ... (ED25519)
```

## 1. Try the sample web dashboard (no root, 1 command)

Downloads the signed release for your CPU architecture (`uname -m`) into a private temporary folder, verifies the Ed25519 signature and SHA-256 checksum, and runs the loopback-only sample dashboard (`127.0.0.1:8611`). Press `Ctrl+C` to stop and wipe the temporary folder.

```bash
bash installer/install-spudguard.sh --demo --release v1.2.0
```

Or use `--guided` for a short interactive walkthrough:

```bash
bash installer/install-spudguard.sh --guided
```

## 2. Preview a Linux install (`--dry-run`, no root)

Pick the role for this machine:
- `manager-gateway` — local manager (`spudd`), mTLS gateway, daily backup timer, and live web dashboard
- `sensor` — standalone Linux endpoint sensor (`spud-agent` + `spudctl`)
- `console` — offline snapshot dashboard (`spud-console`)

```bash
bash installer/install-spudguard.sh --dry-run --role manager-gateway --release v1.2.0 --link-spudctl
```

Optional flags for `manager-gateway`:
- `--link-spudctl` — create a receipt-tracked symlink at `/usr/local/sbin/spudctl`
- `--with-fleet-sensor` — also stage `spud-agent` and `spud-agent.service` in `/opt/spudguard/build/` for `spudctl fleet`
- `--with-update-check` — also stage the disabled read-only `spudguard-update-check.timer`

To verify a local download offline without touching the network:

```bash
bash installer/install-spudguard.sh --verify-only \
  --archive "$PWD/downloads/spudguard-v1.2.0-$(uname -m)-unknown-linux-gnu.tar.gz" \
  --allowed-signers "$PWD/installer/allowed_signers"
```

## 3. Stage files on the machine (root)

Copy the authenticated toolkit into a root-owned `0700` directory first (in a root shell, omit `sudo`):

```bash
set -euo pipefail
kit=/usr/local/libexec/spudguard-setup
sudo mkdir -m 0700 "$kit"
sudo install -o root -g root -m 0600 \
  installer/install-spudguard.sh \
  installer/uninstall-spudguard.sh \
  installer/verify_release_tarball.sh \
  installer/install_payload.py \
  installer/allowed_signers \
  installer/VERSION \
  "$kit/"

sudo bash "$kit/install-spudguard.sh" \
  --role manager-gateway \
  --release v1.2.0 \
  --link-spudctl \
  --with-fleet-sensor
```

Then follow the printed next steps and [Getting started](../docs/public/GETTING-STARTED.md) to configure `/etc/spudguard*` and enable the services when ready.

## 4. Remove a staged role

Stop and disable the role's units first, preview removal, then run uninstall:

```bash
sudo bash "$kit/uninstall-spudguard.sh" --role manager-gateway --dry-run
sudo bash "$kit/uninstall-spudguard.sh" --role manager-gateway
```

By default, accounts, `/etc` configuration, keys, evidence, and backups are preserved. Pass `--purge-data` only if you want to delete installer-created data-only directories under `/var/lib/spudguard-*` (`/var/lib/spudguard-shadow/model-keys`, `/etc` configuration, accounts, and keys stay protected, and ambiguous directories are refused).
