<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img src="docs/assets/hero-light.svg" width="1200" alt="SpudGuard — Self-hosted Linux and home-network security monitoring: no cloud needed, plain-English cases, read-only by default">
</picture>

# SpudGuard

**Self-hosted intrusion detection and security monitoring for Linux machines and home networks.**

Lightweight Linux sensors send host logs and network activity to one box you own, turning noisy
events into plain-English daily security cases you can trace back to the raw records. Runs locally
in Rust with **no cloud account**, **no subscription**, and **no GPU required** — and **never
changes a machine unless you explicitly turn active containment on**.

**Apache-2.0** · **Linux x86_64 & ARM64** · **Read-only by default** · **Optional AI (cloud API or local)**

[Quick start](#quick-start) · [Install v1.4.0](#verified-release-install) · [No GPU / AI options](#optional-ai-no-gpu-required) · [What works & still needed](#what-works-in-v140) · [Docs](#documentation) · [Security](SECURITY.md) · [Privacy](PRIVACY.md)

<p align="center"><a href="docs/assets/screenshots/overview-obsidian-rail.png"><img src="docs/assets/screenshots/overview-obsidian-rail.png" width="860" alt="SpudGuard web dashboard showing sample data: fleet health, open security cases waiting for review, and machine status."></a></p>

*The local web dashboard (built-in sample data): open cases waiting on you, machine health, and full evidence trails.*

---

## Quick start

**What you need:**
- **To preview the dashboard right now:** any `x86_64` or `aarch64` Linux machine with glibc 2.39+ (Ubuntu 24.04+, Debian 13+) — uses the prebuilt `v1.4.0` binary, no Rust required.
- **To monitor your network:** one always-on Linux box (2 cores, 2 GB RAM, 32 GB disk) + Linux machines you want sensors on. Optional router flow export (UniFi, OPNsense, pfSense, MikroTik, OpenWrt) adds network visibility for Windows, macOS, and IoT devices.
- **No GPU, no AI key, and no cloud account required.**

<a id="verified-release-install"></a>

### 1. Guided signed Linux installer (`v1.4.0`, recommended)

Try the loopback sample web dashboard with no root (verifies the OpenSSH Ed25519 signature and exact SHA-256 before reading anything inside the archive):

```bash
bash installer/install-spudguard.sh --demo
```

Or run the short interactive walkthrough (supports `--dry-run`, `manager-gateway`, `sensor`, and `console` roles, optional `--link-spudctl`, `--with-fleet-sensor`, and `--with-update-check`, plus receipt-checked uninstall):

```bash
bash installer/install-spudguard.sh --guided
```

See [installer/README.md](installer/README.md) and [Guided Linux install](docs/public/LINUX-INSTALL.md) for offline verification, root staging, and removal.

<details>
<summary><strong>Manual download, verify &amp; unpack commands (v1.4.0)</strong></summary>

Signed `x86_64` and `aarch64` Linux bundles live on the
[Releases page](https://github.com/ThePotatoLordsLaboratory/spudguard/releases). This block
downloads `v1.4.0`, verifies the OpenSSH Ed25519 signature and exact SHA-256 checksum, and unpacks
all 14 binaries, example configs, and systemd units:

```bash
VER="v1.4.0"
ARCH="$(uname -m)" # x86_64 or aarch64 (requires glibc 2.39+: Ubuntu 24.04+, Debian 13+)
ARCHIVE="spudguard-${VER}-${ARCH}-unknown-linux-gnu.tar.gz"
BASE="https://github.com/ThePotatoLordsLaboratory/spudguard/releases/download/${VER}"

mkdir -p ~/spudguard-install && cd ~/spudguard-install
curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/SHA256SUMS"
curl -fsSLO "${BASE}/SHA256SUMS.sig"

cat <<'EOF' > allowed_signers
spudguard-release namespaces="spudguard-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHFZp2ve7ckZBnmjzUFW8F8mvTtDF33Sb1VY1Np3Khg5
EOF

ssh-keygen -Y verify -f allowed_signers -I spudguard-release -n spudguard-release -s SHA256SUMS.sig < SHA256SUMS &&
  awk -v f="$ARCHIVE" '$2 == f && NF == 2 { n++; row=$0 } END { if (n != 1) exit 1; print row }' SHA256SUMS |
  sha256sum --check --strict - &&
  tar -xzf "$ARCHIVE" &&
  echo "VERIFIED & UNPACKED: spudguard-${VER}-${ARCH}-unknown-linux-gnu/"
```

Continue only if it prints `Good "spudguard-release" signature`, `OK`, and `VERIFIED & UNPACKED`.
Cross-check the release signing key fingerprint (`SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4`,
principal/namespace `spudguard-release`) in [SECURITY.md](SECURITY.md#release-signing-key) and the
release notes.

**Next steps from the unpacked folder (`bin/`, `config/`, `units/`):**
- **Test the web dashboard with sample data (no sensors or database needed):**
  ```bash
  umask 077 && demo=$(mktemp -d)
  openssl rand -hex 32 > "$demo/token"
  printf 'bind = "127.0.0.1:8611"\ntoken_file = "%s/token"\n' "$demo" > "$demo/console.toml"
  ./spudguard-v1.4.0-$(uname -m)-unknown-linux-gnu/bin/spud-console --config "$demo/console.toml" --demo
  ```
  In a second terminal, fetch the sample overview (or follow [Getting started](docs/public/GETTING-STARTED.md) for browser sign-in):
  ```bash
  printf 'Authorization: Bearer %s\n' "$(cat "$demo/token")" | curl --fail --header @- http://127.0.0.1:8611/
  ```
- **Deploy on your network:** Follow **[Getting started](docs/public/GETTING-STARTED.md#a-use-the-release-glibc-239-or-newer)**
  to set up the manager, enroll your first Linux sensor, and open the dashboard from your phone, iPad, or desktop.
- **Upgrading an existing `v1.1.0+` install:** Run `spudctl update check` and `spudctl update apply --plan`
  (or view `/updates` in the dashboard; automatic updates stay off by default).

</details>

<a id="1-look-around-first-60-seconds"></a>

### 2. Preview in a browser or build from source

Use this on macOS, Windows, older Linux (glibc < 2.39), or if you want to build from source.
**Requires Rust 1.99+ and a C compiler (`gcc` or `clang`); the first compile takes ~2–3 minutes.**

- **Generate a static HTML dashboard preview** (opens directly in any browser, no server or token needed):
  ```sh
  cd rust
  cargo run --locked -p spud-console --example console_preview
  ```
- **Build all 14 release binaries from source** (outputs to `rust/target/release/`):
  ```sh
  cd rust
  cargo build --workspace --release --locked
  ```

---

## What it catches & how it works

![How SpudGuard works: sensors send records over mutual TLS to one local manager box, and you inspect cases in a private web dashboard.](docs/assets/architecture.svg)

1. **Lightweight Linux sensors (`spud-agent`)** watch the logs, journal, audit rules, processes, and files you pick (designed for **32 MB RAM / 0.5 CPU core**). Each sensor spools locally across restarts and reports any gaps.
2. **One local manager box (`spudd`)** receives enrolled sensor events over pinned mutual TLS 1.3, stores evidence in SQLite, and groups detections into plain-English daily cases. The supplied manager service denies outbound IP traffic by default so your core evidence store stays network-isolated.
3. **Private web dashboard (`spud-console`)** runs on `127.0.0.1` (reach it over SSH tunnel or Tailscale/WireGuard). Fast server-rendered HTML with no JavaScript required, 14-day device sign-in, QR phone pairing, and passkey-protected Admin Mode.
4. **You stay in control.** Out of the box, SpudGuard only observes and reports. Optional network host quarantine (UniFi, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, Linux `nftables`, webhook) starts in **Trial** dry-run mode behind Admin Mode, an explicit per-host allowlist, and a one-click **Emergency stop**.

**What SpudGuard detects out of the box (no AI needed):**
- **Host threats:** SSH/sudo/login anomalies, file integrity changes, suspicious shell pipelines and command activity, unexpected listening ports, and optional tamper-evident local event logs ("black box" flight recorder for post-incident audits).
- **Network & router activity:** Host connection metadata (including VLAN/QinQ), IPFIX/NetFlow v9 router flows, DNS/DoH/DoT/beaconing anomalies, and offline IP scope, region, and port labels (drop in your own local MaxMind/DB-IP `.mmdb` files for country/city/ASN with zero external lookups).
- **Traceable cases:** Every case links straight to the underlying host records, owning process, and connected IPs/ports — never a black-box score you can't verify.

---

## Optional AI (no GPU required)

You do **not** need a GPU or local LLM to protect your network and trace cases. Pick whichever tier fits your hardware:

1. **No AI (default — any 2-core / 2 GB Linux box):** Full deterministic detection, daily briefs, case timelines, network and process evidence, backups, and alerts with zero outbound traffic.
2. **Cloud API or account sign-in (optional — no GPU needed):** Sign in with ChatGPT/OpenAI, Google Gemini, Claude, OpenRouter, GitHub Models, or any of **38 built-in providers** (OAuth PKCE / device flow or API key) directly in `/models` for plain-English case explanations and evidence checks. External APIs receive only the case summaries you choose to send and may charge for usage.
3. **100% local models (optional — local GPU or CPU server):** Connect `Ollama`, `llama.cpp`, or `vLLM` to keep AI triage completely on your own LAN. Run our open-source Apache-2.0 fine-tuned SpudGuard models from [**PotatoLordsLaboratory (Hugging Face)**](https://huggingface.co/PotatoLordsLaboratory) — [**`kev-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/kev-4b-spudguard) *(recommended Line 1 screening model)*, [**`vega-u-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/vega-u-4b-spudguard) *(~15 MB adapter)*, and our custom 12.8 GB [**`Zero-Cool-Mini-LookAtMyQuant-12.8GB`**](https://huggingface.co/PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB) quant — or any strong structured-JSON model (such as [PrismML ternary 27B](https://huggingface.co/prism-ml)).

**AI safety rule:** Models are strictly **advisory**. No AI model can run commands, edit configs, or approve containment on its own.

<details>
<summary><strong>Advanced: multi-stage AI review & recommended Hugging Face models</strong></summary>

SpudGuard supports optional staged AI review: fast screening (Line 1), deeper evidence investigation (Line 2), and separate second-opinion review or external advisor connector such as FXBot / OpenClaw / HTTPS webhook (Line 3 — [FXBot integration](docs/FXBOT-INTEGRATION.md)).

![Deterministic screening, optional model investigation, and separate advisory review.](docs/assets/ai-defense-layers.svg)

Our Apache-2.0 synthetic-trained models and quantizations live on [**PotatoLordsLaboratory (Hugging Face)**](https://huggingface.co/PotatoLordsLaboratory) — start any model in `mode = "advice"` and run `spudd qualify-model` first:

| Stage | Recommended local / API models | Notes |
|---|---|---|
| **Screening (Line 1)** | [**`PotatoLordsLaboratory/kev-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/kev-4b-spudguard) *(recommended)* or [**`PotatoLordsLaboratory/vega-u-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/vega-u-4b-spudguard) *(~15 MB adapter)* | Apache-2.0, 100% synthetic-trained single-pass decision models (`84.9%` / `82.2%` qual73 accuracy) |
| **Investigation (Line 2)** | [**PrismML ternary 27B GGUF**](https://huggingface.co/prism-ml) (~6–8 GB GGUF) or [**`PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB`**](https://huggingface.co/PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB) | Fits on a 16 GB GPU (or use any strong structured-JSON cloud/local model via OpenAI/Gemini/Claude/`Ollama`/`llama.cpp`/`vLLM`) |
| **Deep review (Line 3)** | **DeepSeek**-class or frontier reasoning model | Local, cloud API, or via optional advisory connector (FXBot, OpenClaw, webhook) |
| **Cyber specialist (Line 4)** *(planned)* | [**Blackfrost AI**](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) | Post-v1.4.0; provider integration and privacy contract still in progress |

See [Model and privacy boundaries](docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md) and [Recommended hardware & models](docs/public/RECOMMENDATIONS.md#optional-a-local-ai-model).

</details>

<details>
<summary><strong>More dashboard screenshots & themes (Black & Ivory)</strong></summary>

Captures of the compiled console serving built-in sample data (1280 × 900). Switch between three finishes (**Obsidian Rail + Ivory**, **Obsidian & Ivory Dark**, **Warm Ivory Studio**) and three accents (**Cobalt**, **Harvest Gold**, **Pure Ink**) in `/settings?tab=theme`.

![Black & Ivory console themes and accents.](docs/assets/console-themes.svg)

| Obsidian & Ivory Dark | Warm Ivory Studio |
|---|---|
| ![Overview in Obsidian and Ivory Dark](docs/assets/screenshots/overview-obsidian-dark.png) | ![Overview in Warm Ivory Studio](docs/assets/screenshots/overview-warm-ivory.png) |
| **Needs you** | **Action playbooks** |
| ![Needs you queue with sample case](docs/assets/screenshots/needs-you-obsidian-rail.png) | ![Action playbooks in dry-run Learning mode](docs/assets/screenshots/playbooks-obsidian-rail.png) |

All nine captures: [Overview (Obsidian Rail)](docs/assets/screenshots/overview-obsidian-rail.png) · [Overview (Dark)](docs/assets/screenshots/overview-obsidian-dark.png) · [Overview (Warm Ivory)](docs/assets/screenshots/overview-warm-ivory.png) · [Traffic](docs/assets/screenshots/traffic-obsidian-rail.png) · [Machines](docs/assets/screenshots/machines-obsidian-rail.png) · [AI & Models](docs/assets/screenshots/models-obsidian-dark.png) · [Playbooks](docs/assets/screenshots/playbooks-obsidian-rail.png) · [Needs you](docs/assets/screenshots/needs-you-obsidian-rail.png) · [Settings](docs/assets/screenshots/settings-theme-warm-ivory.png).

</details>

<details>
<summary><strong>Optional tamper-evident local event log ("black box")</strong></summary>

![Locally retained segments, storage reports, spot checks, and inspection result.](docs/assets/blackbox-audit-loop.svg)

Each sensor can optionally retain a bounded, hash-chained local event log ("black box" flight recorder, 1–10,240 MiB) so you can pull a small window of raw history when investigating a case. Quiet-day spot audits are opt-in and off by default. See [Manual inspection procedure](docs/public/CONFIGURATION.md#inspect-a-black-box).

</details>

---

## Resource budgets

| Component | Target / default |
|---|---|
| **Each Linux sensor** | Design target **32 MB RAM** (`32,000,000` bytes combined RSS) and **0.5 CPU core** average (up to 40 MB working ceiling only when measured black-box recording needs it) |
| **Manager & gateway** | `lightweight` default: **256 MB RAM**, **1 CPU core** (`balanced` and `high-throughput` profiles available via `spudctl resources`) |
| **Optional sensor event log** | Configurable **1 to 10,240 MiB** (5,120 MiB planning default) |

See [Hardware and sizing](docs/runbooks/HARDWARE-AND-SIZING.md).

---

## What works in v1.4.0

| Status | What's included |
|---|---|
| **Ready to use** | Guided signed Linux installer (`installer/`, `--demo`, `--guided`, `--dry-run`, receipt-checked uninstall), signed 14-binary Linux releases (`x86_64` & `aarch64`), Linux host sensors, mTLS gateway, local SQLite manager, daily brief & web dashboard, VLAN/QinQ host network sensor (`spud-netsensord`), IPFIX/NetFlow v9 router flow collector (with DoH/DoT/beaconing checks, `2750`/`0640` shared conversation summaries, and regime-shift detection), offline IP scope/port labels + optional local `.mmdb` GeoIP, offline Threat Alert Summary cards, shell AST & AI-agent hook inspection, daily backups/restore, ntfy phone alerts, signed self-update (`spudctl update` & `/updates`), automated CI dependency scanning (`osv-scanner` + Dependabot), and offline operator tools (`case-bundle`, `rules-test`, `posture-eval`, `intel-bundle`) |
| **Opt-in (starts advisory / Trial / off by default)** | **Flow-confirmed escalation & Line 2 settle delay (`spudd`):** `[feeds.flow_summary]` reads `spud-flowd` conversation summaries read-only to escalate inbound probes that draw host replies (`Outcome::Now` → `manager_playbook_escalations` with offline Threat Alert Summary cards) and holds medium/low gateway/flow cases for `settle_seconds` before Line 2 review; **UniFi IPS context & dry-run blocklist adapter (`spud-feeds`, `spudd::unifi_block`):** class-200 enforcement/zone extraction and fail-closed dry-run UniFi Local API external blocklist/port-forward adapter; **Linux fileless & persistence defense (`spud-agent`):** `[proc_watch]` and `[persistence_watch]` wired into `spud-ingest` and 7 `spudd` rules; **Last-mile wiring:** firewall logs (`spud-feedsd`), shell AST evidence (`[detection] enable_shell_ast`), `spud-netsensord` extended sidecar alerts in `spudd`, loopback OTLP `/v1/logs`, live posture polling, plus `[arp_watch]` & `[posture_export]`; cloud API or local AI review (38-provider catalogue, OAuth PKCE/Device sign-in), passkey Admin Mode & hardware-key quarantine guard, QR phone/sensor pairing, tamper-evident sensor event log, sanitized community case export, and **network host quarantine** across 8 router/hypervisor providers (`allow_quarantine_actions`, starts in Trial dry-run behind an empty allowlist + Emergency stop; [details](docs/NETWORK-HOST-QUARANTINE.md)) |
| **Windows & macOS** | Full browser access to the dashboard plus network visibility via router flows and DNS summaries. No native endpoint sensor yet ([Windows access & coverage](docs/WINDOWS-ACCESS-AND-COVERAGE.md)) |
| **Not ready / audit status** | No independent third-party security audit has been completed. Separate privileged containment crate (`spud-execd`) stays off and unqualified pending Stage A3/A4 hardware drills. Browser passkeys unlock Admin Mode only (not full device sign-in yet). See [System state](docs/SYSTEM-STATE.md) |

## Still needed (after v1.4.0)

SpudGuard is an actively evolving open-source core, not a finished or externally audited product.
Here is what is **still needed** next ([full roadmap](docs/UPCOMING-UPDATES.md)):

| Area | Still needed |
|---|---|
| **Live qualification & real-device proof** | Clean-machine install and 7-day fleet soak receipts (including privileged `CAP_NET_RAW` live capture RSS/CPU measurement for `spud-netsensord` extended sidecar and real-endpoint qualification for `[proc_watch]` + `[persistence_watch]`); live `spudctl update` rollback drill; live phone-camera QR and physical YubiKey tests; real-hardware proof of all 8 quarantine providers |
| **Packages & gateway backups** | Native `.deb` / `.rpm` distribution packages; bundling `sg-table-load` helper alongside the 14 ELF binaries; gateway store included in daily backups; optional application-layer backup bundle encryption |
| **Richer playbooks & console gaps** | Action playbooks for exfiltration, C2, rogue device, and backup tampering; owner-authored playbooks; **Quarantine now** button; remaining pending console views |
| **Full passkey sign-in & Stage A3/A4** | Passkey device sign-in beyond Admin Mode, short-code sensor enrollment, and Stage A3/A4 hardware-key containment qualification |
| **Native Windows & macOS sensors** | Native endpoint sensors (`spud-win-agent`, `spud-macos-agent`) sharing the same mTLS gateway and 32 MB / 0.5-core budget |
| **Line 4 cyber specialist & companions** | Dedicated cybersecurity model tier via [Blackfrost AI](https://blackfrostai.com) ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)), plus companion tools (Prometheus exporter, TUI, read-only MCP server, syslog bridge, signed threat packs) |
| **Independent security audit** | External third-party security audit and follow-up verification |

Already available separately: the read-only advisory FXBot plugin
([`ThePotatoLordsLaboratory/fxbot-plugin-spudguard`](https://github.com/ThePotatoLordsLaboratory/fxbot-plugin-spudguard))
is listed in FXBot `0.16.0+` under **Plugins → Browse → Listed**.

> **Want something added or improved?** Open a pull request or issue for any playbook, router driver, sensor collector, installer improvement, or fix — we'll review it!

---

## Safety rules

- Run SpudGuard only on networks and machines you own or administer, alongside your existing defenses.
- Keep the web dashboard private (loopback, SSH tunnel, or private VPN).
- Review outbound data before enabling cloud AI APIs or webhooks, and inspect sanitized exports before sharing.
- AI models never execute commands or approve actions. Active quarantine runs only if you explicitly enable Live mode on allowlisted hosts, and **Emergency stop** halts all leases.
- Back up and test restoring both manager and gateway before upgrading.

---

## Documentation

| Guide | What it covers |
|---|---|
| [Getting started](docs/public/GETTING-STARTED.md) | Full walkthrough: manager, first sensor, browser sign-in, verification, and rollback |
| [Documentation index](docs/INDEX.md) | Every guide, organized by task |
| [Device access](docs/public/DEVICE-ACCESS.md) · [Windows access & coverage](docs/WINDOWS-ACCESS-AND-COVERAGE.md) | Phone, iPad, and desktop access over SSH/VPN, plus Windows/macOS visibility |
| [Recommendations](docs/public/RECOMMENDATIONS.md) | Hardware sizing, cloud vs. local AI models (Hugging Face), alerts, and backups |
| [Optional configuration](docs/public/CONFIGURATION.md) | Admin unlock, playbooks, quiet hours, GeoIP, and black-box inspection |
| [Guided Linux install](docs/public/LINUX-INSTALL.md) · [Installer toolkit](installer/README.md) | Signed Linux installer (`--demo`, `--guided`, `--dry-run`), roles, and credential-safe removal |
| [Router integrations](docs/routers/ROUTER-INTEGRATIONS.md) · [Hardware & sizing](docs/runbooks/HARDWARE-AND-SIZING.md) | Flow export from OPNsense, pfSense, OpenWrt, MikroTik, and UniFi |
| [Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md) · [Scenario playbooks](docs/SCENARIO-ACTION-PLAYBOOKS.md) | Opt-in Trial/Learning/Live quarantine, 8 providers, and 16 incident scenarios |
| [Approval methods](docs/public/APPROVAL-METHODS.md) · [Passkey preview](docs/public/PASSKEY-SETUP.md) | Password, TOTP, SSH, hardware keys, and WebAuthn passkeys |
| [Operator field manual](docs/runbooks/README.md) · [Incident runbooks](docs/runbooks/INCIDENT-RUNBOOKS-16-SCENARIOS.md) · [Troubleshooting](docs/runbooks/OPERATIONS-TROUBLESHOOTING.md) | Incident response checklists and troubleshooting |
| [FXBot integration](docs/FXBOT-INTEGRATION.md) · [AI review](docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md) · [Verdict v2](docs/VERDICT-CONTRACT-V2.md) | External advisory connectors and structured AI verdict contracts |
| [System state](docs/SYSTEM-STATE.md) · [Operator checks](rust/crates/spudctl/OPERATOR-CHECKS.md) · [Roadmap](docs/ROADMAP-TO-RELEASE.md) · [Upcoming updates](docs/UPCOMING-UPDATES.md) | Current status, offline readiness checks, release history, and post-v1.4.0 roadmap |
| [Share sanitized cases](docs/COMMUNITY-CASES.md) · [Community cases](community-cases/README.md) | 100% opt-in sanitized export of cases or false positives to help improve rules |
| [Contributing](docs/public/CONTRIBUTING.md) · [Security policy](docs/public/SECURITY.md) · [Privacy policy](PRIVACY.md) | How to contribute playbooks/code, report vulnerabilities privately, and review local/outbound data boundaries |

### Share playbooks or sanitized cases

- **Share a playbook or runbook:** Open a [Playbook Submission issue](.github/ISSUE_TEMPLATE/playbook-submission.yml) (no Git needed) or a [pull request](.github/PULL_REQUEST_TEMPLATE.md) using synthetic addresses (`192.0.2.10`, `host1.example.test`). See [Contributing](CONTRIBUTING.md#share-your-playbooks).
- **Share a sanitized case:** SpudGuard has zero telemetry and never uploads data. Export a scrubbed case (or batch up to 5,000), review it yourself, and open a [Community Case issue](.github/ISSUE_TEMPLATE/community-case-share.yml) or PR under [`community-cases/`](community-cases/README.md).

## Project layout

<img src="assets/icon.svg" width="22" height="22" alt=""> The [Rust workspace](rust/Cargo.toml) contains 23 focused crates.

<details>
<summary><strong>View all 23 crates</strong></summary>

| Crate | Responsibility |
|---|---|
| `spud-agent` | Linux endpoint sensor, durable spool, and optional event recorder |
| `spud-netsensor` | Host network metadata capture |
| `spud-flow` | IPFIX, NetFlow v9, and daily network summaries |
| `spud-feeds` | Router, storage, and DNS event receivers |
| `spudd` | Manager, gateway, and live console entry points |
| `spud-ingest` | Event normalization |
| `spud-detect` | Deterministic detection rules |
| `spud-intel` | Offline threat lists and posture matching |
| `spud-ai` | 38-provider catalogue, OAuth sign-in, and advisory review |
| `spud-cases` | Cases, retention, archive, and sanitized export |
| `spud-console` | Server-rendered web dashboard, sessions, and operator requests |
| `spud-notify` | Notifications and quiet-hour rules |
| `spud-backup` | Snapshots, restore drills, and confidence checks |
| `spudctl` | Operator CLI: fleet, self-update, and offline checks |
| `spud-response` | Response policy and scenario limits |
| `spud-remediate` | Remediation catalogue and policy |
| `spud-execd` | Separate privileged containment tools (off, unqualified) |
| `spud-labgate` | Scoped SSH access for test environments |
| `spud-core` | Durable work queue and hash-chained log |
| `spud-proto` | Shared types and strict canonical parsing |
| `spud-store` | SQLite and private state access |
| `spud-wire` | Sensor mTLS transport protocol |
| `spud-sys` | Linux system calls (narrow unsafe boundary) |

</details>

## License

[Apache License 2.0](LICENSE) · [Third-party dependency inventory](THIRD-PARTY-NOTICES.md) · [Third-party licence texts](THIRD-PARTY-LICENSES.txt) · [Contributing](CONTRIBUTING.md)
