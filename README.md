<p align="center"><img src="docs/assets/graphics/spudguard-hero-banner-1280x480.png" width="1280" alt="SpudGuard in Black and Ivory: a matte black box with a glowing Cobalt shield on a black background, with thin Cobalt and grey lines running from its side across an ivory panel to three small square nodes."></p>

# SpudGuard

**Rust workspace** · **Apache-2.0** · **Linux x86_64 / aarch64** · **Zero-JS console** · **Air-gapped manager mode¹**

SpudGuard turns Linux events and network metadata into cases you can investigate on your own hardware.
Open the daily brief, find the machine behind a finding and inspect the records that led to it.
You can do that without a cloud account, a model or a subscription.

[60-second demo](#1-look-around-first-60-seconds) · [Install](#verified-release-install) · [What works in v1.1.0](#what-works-in-v110) · [Still needed](#still-needed-after-v110) · [Operator guides](#documentation) · [Security](SECURITY.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img src="docs/assets/hero-light.svg" width="1200" alt="SpudGuard — Linux sensors, a local evidence store and a browser console">
</picture>

## How it fits together

![Sensor records cross a mutually authenticated gateway into an isolated manager. The console reads local state. Optional review and containment are separate.](docs/assets/architecture.svg)

1. A **sensor** tails selected logs, journal or audit sources, watches files and keeps a durable spool. It reports gaps.
2. The **gateway** authenticates enrolled sensors with pinned mutual TLS 1.3. The manager reads the local handoff and records cases in SQLite.
3. The **console** reads the manager’s state over the local filesystem. With sign-in configured, it can submit answers and permitted requests through separate inboxes.
4. The **operator** decides what to investigate and what to change. Network host quarantine is opt-in and starts in **Trial**, where nothing acts. The older privileged containment crate, `spud-execd`, stays off.

¹ The supplied manager unit denies IP traffic. “Air-gapped” here describes service isolation.
The machine still has a networked gateway. A remote model, webhook or notification destination
needs a deliberate network path from the component that calls it.

## Three lines of review

<p align="center"><img src="docs/assets/graphics/spudguard-defense-layers-1200x675.png" width="900" alt="Three lines of review in Black and Ivory: three floating panes in a row on an ivory background, a frosted grey pane with a Cobalt edge, a black pane behind clear glass and a bronze-tinted pane with a gold edge, then a black cube glowing Cobalt at its base for the sensor's black box."></p>

![Deterministic screening, optional model investigation, and a separate advisory review. No model runs a command; only an owner-enabled Live action playbook can act on a Line 2 reading.](docs/assets/ai-defense-layers.svg)

Detection works on its own. A fixed guard can screen cases before an optional first model.
Line 2 examines evidence and citations. Line 3 can provide a separate review. The optional
external agent connector has a bounded advisory contract and a connectivity test. Its replies
cannot count as an independent model vote or authorize an action.
[Connect FXBot, OpenClaw or a webhook](docs/FXBOT-INTEGRATION.md)

**What can act.** By default, and in **Trial** or **Learning** mode, SpudGuard is advisory: nothing
blocks, quarantines or changes a host. Network host quarantine acts only after you set
`allow_quarantine_actions = true`, unlock **Admin Mode**, configure a network host, name each host
in a per-host allowlist that starts empty, list your critical machines as **Protected
infrastructure** and switch to **Live**. Then a Line 2 `suspicious` reading on a high or critical
case, whose alert carries an attack tag, for an allowlisted and unprotected host can open a
lease-bounded quarantine automatically. Line 3 inspects or repairs a quarantined host only when you
press for it, with confined verbs, exact-undo snapshots and the site repair door. **Emergency stop**
halts every action playbook and asks every network host to release its leases. The separate
privileged `spud-execd` containment path stays off and unqualified.
[Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md)

The **38-provider catalogue** describes local servers, API keys, enterprise credentials and
account sign-in entries. Clean-room OAuth supports both **browser PKCE** (including paste-code
and CSRF-safe callback confirmation) and **RFC 8628 device flow**, with built-in endpoints for
ChatGPT / OpenAI Account, Google Gemini, Hugging Face, Vercel AI Gateway, OrcaRouter, OpenRouter
and GitHub Models plus an in-console **Save OAuth app** form for public-client custom OIDC apps
(no client secret is ever requested or stored). Signed-in accounts can be selected on Lines 1, 2
and 3 and remain strictly advice-only. A catalogue entry does not guarantee access; supply your
own client registration where required. External services can receive case information and charge
for use. [Model and privacy boundaries](docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md)

### Recommended models & Hugging Face

Our open-source models and quantizations live on [**PotatoLordsLaboratory (Hugging Face)**](https://huggingface.co/PotatoLordsLaboratory) — start with the [**SpudGuard Line 1 Decision Models**](https://huggingface.co/collections/PotatoLordsLaboratory/spudguard-line-1-decision-models-6b18a9a6518797c49233d71c) collection. Start any model in `mode = "advice"` and run `spudd qualify-model` before trusting verdicts.

| Line | Recommended models | Notes |
|---|---|---|
| **Line 1 · screening** | [**`PotatoLordsLaboratory/kev-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/kev-4b-spudguard) *(recommended)* or [**`PotatoLordsLaboratory/vega-u-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/vega-u-4b-spudguard) *(~15 MB adapter)* | Apache-2.0, 100% synthetic-trained single-pass decision models (`84.9%` / `82.2%` qual73 disposition accuracy, zero private data) |
| **Line 2 · investigation** | [**PrismML ternary 27B GGUF**](https://huggingface.co/prism-ml) (~6–8 GB GGUF) or our custom 12.8 GB Inkling/Zero-Cool quant [**`PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB`**](https://huggingface.co/PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB) | Fits on a single 16 GB GPU (or run any strong structured-JSON model via `llama.cpp`, `vLLM` or `Ollama`). Upstream `Zero-Cool-Mini` is an `in-testing` preview: read its model card and qualify locally first |
| **Line 3 · deep review** | **DeepSeek**-class or higher reasoning model | Local or cloud, or through an optional advisory connector (FXBot, OpenClaw or HTTPS webhook); review outbound data first |
| **Line 4 · cyber specialist** *(planned, post-v1.1.0)* | Large cybersecurity specialist model via [**Blackfrost AI**](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) | Not in v1.1.0 yet; provider integration, privacy boundaries and contract are still being worked out |

See [Recommended models, hardware and sizing](docs/public/RECOMMENDATIONS.md#optional-a-local-ai-model) for VRAM sizing and transport options.

## The black box

![Locally retained segments, storage reports, random selection, checkpoint and threat checks, and the inspection result.](docs/assets/blackbox-audit-loop.svg)

A sensor can keep a bounded, tamper-evident flight recorder. By default a full recorder
preserves its oldest records and counts missed writes. Inspect the last reported capacity,
then request a small window from a named or randomly chosen eligible sensor. The manager
checks available chain evidence and scans returned records for threat indicators.
A sample cannot certify an entire day.

**Quiet-day automation is opt-in and off by default.** When enabled, it asks for a spot audit only
after a day with positive attack-check coverage and no attack at the configured severity.
Start with the [manual inspection procedure](docs/public/CONFIGURATION.md#inspect-a-black-box) and verify each receipt.

## Operator console

![Black & Ivory in its three finishes, Obsidian Rail + Ivory, Obsidian & Ivory Dark and Warm Ivory Studio, then its three accents, Cobalt, Harvest Gold and Pure Ink.](docs/assets/console-themes.svg)

Open `/brief` for the day, `/needs-you` for what waits on you, `/machines` for sensor coverage and
budgets, `/playbooks` for policy previews and action playbooks, and `/models` for review settings.
Server-rendered pages use forms and accessible SVG charts, with no JavaScript.

The console has one look, **Black & Ivory**. A fresh console opens in **Obsidian Rail + Ivory**
with the **Cobalt** accent and **Live** motion. Pick one of three finishes (**Obsidian Rail +
Ivory**, **Obsidian & Ivory Dark**, **Warm Ivory Studio**), one of three accents (**Cobalt**,
**Harvest Gold**, **Pure Ink**) and the motion (**Live** or **Paused**) during `/setup` or at
`/settings?tab=theme`. A device that asks for reduced motion is always still. The choice is kept in
this browser only and changes nothing on the manager. The strip above is drawn from the stylesheet
colours: these are design previews, not screenshots of a running console.

What the console includes in v1.1.0:

- **Sign in once for 14 days, with passkey Admin Mode and QR pairing.** A device's sign-in lasts
  14 days, on the loopback address and on a private host name alike, and for all of it the device
  may answer cases and change settings. **Admin Mode** unlocks with a password, TOTP, SSH
  challenge or a **browser WebAuthn ES256 passkey** (`admin_passkeys_file`, isolated
  `/settings/passkey` ceremony page with monotonic `signCount` rollback checks and CLI pinning via
  `spudd console-admin-init`), and stays unlocked until you lock it or sign out, up to 14 days.
  Opt-in `require_hardware_key_for_live_quarantine = true` requires a passkey or touched `sk-`
  hardware key before Live mode, allowlist edits or quarantine release. Inline zero-JS SVG QR
  codes render directly in **Settings → Pair another phone (QR)** and **Machines → Sensor gateway QR**.
- **Signed self-update status (`/updates`):** Shows installed vs latest release, default-off
  auto-update policy state, update history and read-only `spudctl update` CLI commands
  (`check`, `verify`, `download`, `apply`, `status`, `render-units`) backed by in-process Ed25519
  `SSHSIG` verification, `spudd rehearse-upgrade`, atomic swaps and automatic rollback.
- **1-tap rulings on `/needs-you`:** **Safe / Routine**, **Needs a look** or **Suspicious**. With the
  opt-in `allow_line3_auto_decide`, **Ask Line 3 (Auto-decide)** asks Line 3 for one case at a time,
  up to 240 an hour, and shows **Line 3 decided & why**. Its ruling is recorded as advice, never
  acted on. Line 3 is sent the case in up to 2,400 characters per summary: the event, the sensor's
  evidence, nearby network records, the playbook's facts and the Line 1 and Line 2 readings.
- **Full network evidence on every case.** A case page's **Network & connection evidence** fold
  lists each connected address with its scope (LAN, Tailscale/CGNAT, loopback, site inside or
  public), region, port and usual service, direction, bytes and packets, connection state and the
  owning process (from Linux audit records, and from `/proc` only for processes the sensor's account
  may read under its hardened systemd unit), with links to `/traffic?ip=…`. **Needs you** shows a compact network and process
  line, and `/traffic` tags ports and scopes. The review lines see the same detail, with only
  secrets masked.
- **Offline IP location, no lookups.** Scope, IANA region and a table of 107 port and service
  labels work out of the box. Put your own MaxMind or DB-IP `.mmdb` files (City or Country, and
  ASN) in a folder named by `[geoip] dir` in `site.toml` or `geoip_dir` in `console.toml` to add
  country, region, city and AS. They are read locally; nothing is looked up over the network.
  **Settings → Inputs** shows what was found.
- **Calls per hour you can edit** on `/models` and `/settings`: up to 3,600 an hour for each model
  line, and up to 600 an hour for an external Line 3 advisor such as FXBot.
- **Trial, Learning and Live**, with **network host quarantine**, four built-in **action
  playbooks** and one **Emergency stop**, all opt-in with `allow_quarantine_actions = true` and
  starting in Trial with an empty allowlist. [Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md)
- **Prepare a case for sharing:** with `allow_case_export = true`, a case page builds a scrubbed
  `spudguard.community-case.v1` bundle to read and download as `.json` or `.md`. **Community batch
  share** on the case list exports 1 to 5,000 cases as one `spudguard.community-case-batch.v1`
  `.jsonl` file (at most 16 MiB, one salt per batch). Nothing is uploaded.
  [Share sanitized cases](docs/COMMUNITY-CASES.md)

### Screens from the compiled console

These are captures of the compiled console serving its built-in synthetic fixtures at a desktop width
of 1280 × 900. Every machine, count, date and model name in them is made up.

<p align="center"><a href="docs/assets/screenshots/overview-obsidian-rail.png"><img src="docs/assets/screenshots/overview-obsidian-rail.png" width="860" alt="Overview page in Black and Ivory, Obsidian Rail + Ivory with the Cobalt accent: a black side rail beside an ivory workspace, labelled as sample data, with a Problem banner reading Something is wrong, 5 cases waiting in Needs you with a Review queue button, a row of stations from Sensors to Needs you, an Attention and readiness panel, then cards for fleet health, AI verdicts and black-box recorders."></a></p>

| Overview in Obsidian & Ivory Dark, Cobalt | Overview in Warm Ivory Studio, Cobalt |
|---|---|
| ![The same Overview page in Obsidian and Ivory Dark: a black rail and a black workspace with ivory type and light blue Cobalt accents.](docs/assets/screenshots/overview-obsidian-dark.png) | ![The same Overview page in Warm Ivory Studio: a warm ivory rail beside an ivory workspace, with the current page marked in black and Cobalt accents.](docs/assets/screenshots/overview-warm-ivory.png) |
| **Needs you** in Obsidian Rail + Ivory, Pure Ink | **Action playbooks** in Obsidian Rail + Ivory, Harvest Gold |
| ![Needs you page in Black and Ivory with the Pure Ink accent, labelled as sample data: a sample machine held by Quarantine and Line 3 repair and awaiting release, with its network host, lease, time left, playbook and documentation address, then Line 3's completed read-only review with its verdict, its reason and each inspection step marked OK.](docs/assets/screenshots/needs-you-obsidian-rail.png) | ![Playbooks page in Black and Ivory with the Harvest Gold accent, labelled as sample data: Action Playbooks for quarantine and Line 3 repair in Learning dry-run mode, where nothing is changed, with cards for Quarantine and inspect and Quarantine and repair persistence, each showing its severity, signals, attack confirmation, lease and steps.](docs/assets/screenshots/playbooks-obsidian-rail.png) |

All nine captures, every one in Black & Ivory: Overview in each finish,
[Obsidian Rail + Ivory](docs/assets/screenshots/overview-obsidian-rail.png),
[Obsidian & Ivory Dark](docs/assets/screenshots/overview-obsidian-dark.png) and
[Warm Ivory Studio](docs/assets/screenshots/overview-warm-ivory.png), all with Cobalt;
[Traffic](docs/assets/screenshots/traffic-obsidian-rail.png) in Obsidian Rail + Ivory with Cobalt,
showing the connection filters and that the offline demo has no traffic source connected;
[Machines](docs/assets/screenshots/machines-obsidian-rail.png) in Obsidian Rail + Ivory with Cobalt,
showing the fleet heartbeat and per-sensor budgets;
[AI and Models](docs/assets/screenshots/models-obsidian-dark.png) in Obsidian & Ivory Dark with Cobalt,
showing Admin Mode unlocked and the three review lines;
[Playbooks](docs/assets/screenshots/playbooks-obsidian-rail.png) in Obsidian Rail + Ivory with
Harvest Gold, showing the action playbooks in Learning;
[Needs you](docs/assets/screenshots/needs-you-obsidian-rail.png) in Obsidian Rail + Ivory with
Pure Ink, showing a quarantined sample machine and Line 3's completed review; and
[Settings](docs/assets/screenshots/settings-theme-warm-ivory.png) in Warm Ivory Studio with Cobalt,
showing the theme picker's three finishes, three accents and motion.
Phone layouts, Paused motion and the other finish and accent pairs are not pictured.

## Resource budgets

| Where | Budget |
|---|---|
| Each sensor | Design target **32,000,000 bytes** combined resident memory, helpers included, and **0.5 CPU core** on average. Up to a **40,000,000-byte** working ceiling only for a measured Black Box recording or read-out need |
| Each sensor's Black Box | **1 to 10,240 MiB**, 5,120 MiB in the planning defaults |
| Manager and gateway | `lightweight` by default: one worker, 256 MiB, 1 core. `balanced` and `high-throughput` use a multi-thread Tokio runtime and a larger SQLite cache |

`spudctl resources` shows and edits the plan. A change is a preview until you add `--apply`, and
the console's editor is off by default. The manager and gateway apply the program plan at their
next start. No tool changes a service limit: raise one only by hand, on one machine at a time,
with an operator present and a measurement before and after. Each sensor reports its own memory
and processor use, and **Machines** shows it beside the budget.
[Hardware and sizing](docs/runbooks/HARDWARE-AND-SIZING.md)

## What works in v1.1.0

| Status | Scope |
|---|---|
| Core | 14-binary signed Linux bundles (`x86_64` and `aarch64`), sensors, gateway, manager, case history, daily brief, loopback console in Black & Ivory (three finishes, three accents, Live or Paused motion), VLAN/QinQ `AF_PACKET` capture (`PACKET_AUXDATA` / `SO_TIMESTAMPNS`), multi-host network sensors (`[[feeds.netsensors]]`) with per-sensor health and coded rule names, network and connection evidence with built-in offline IP scope/region/port labels, forced-command SSH `spudd repair-door`, hardened Linux `nftables` quarantine rules, and offline `spudctl` tools (`case-bundle`, `rules-test`, `agent-hook`, `backup-evidence-record`, `posture-eval`, `intel-bundle`, `update`, backup/restore) |
| Windows and macOS | The private console in a browser, and network coverage from router flows and DNS summaries. No native sensor yet: see [Windows access and coverage](docs/WINDOWS-ACCESS-AND-COVERAGE.md) |
| Opt-in | Black box and bounded pulls, quiet-day spot audits, network summaries, ntfy and quiet hours, model review with OAuth PKCE/Device sign-in across built-in and custom OIDC apps, Admin Mode with browser WebAuthn ES256 passkeys and `require_hardware_key_for_live_quarantine`, inline zero-JS SVG QR pairing, signed self-update and default-off auto-update (`/updates`), 14-day device sign-in, 1-tap rulings and Ask Line 3 (Auto-decide), editable calls per hour, resource-plan editing, offline GeoIP `.mmdb` and bidirectional `IpIndex` threat lists, wire/drift anomaly promotion, `spud-flow` DoH/DoT/rogue-DNS and C2 beaconing detectors, cross-source `net_conn`/flow chains, shell pipeline AST inspection, AI-agent harness hook (`--enforce` opt-in), timed gateway block and DNS RPZ planners, sanitized case sharing and batch export of up to 5,000 cases (`allow_case_export`), and operator tools |
| Opt-in, starts in Trial | Network host quarantine (`allow_quarantine_actions`): Trial, Learning and Live modes behind Admin Mode, an empty per-host allowlist, protected infrastructure, eight network host providers, four action playbooks, Line 3 bounded inspection and exact-undo repair through `spudd repair-door`, pre-confirmation lease reconciliation, and the emergency stop. Advisory until you choose Live; in Live, a Line 2 `suspicious` reading on a high or critical case can quarantine an allowlisted host automatically. Prove your own router or hypervisor in Learning before Live |
| Library-only (unit-tested) | Implemented in pure Rust with unit coverage, not yet wired as live collectors: `spud-netsensor` TLS JA4 / TLS 1.2 cert-flag extraction, QUIC Initial packet parser (`quic`) and passive L2 anomaly detector (`l2_anomaly`); `spud-agent` `/proc/net/arp` MAC-flip monitor (`arp_watch`); `spud-feeds` loopback-only OTLP/HTTP JSON log parser (`otlp`); and `net_conn` → `posture_pack` listener export helpers |
| Shadow only | Sixteen scenario playbooks, custom pack validation and what-if decisions |
| Integration pending | Brief receipt, full provider picker, pending draft viewer, local-time console controls, live manager posture-pack reading, and handset receipt probes |
| Qualification required | Live clean-machine install and 7-day sensor soak receipts, live self-update rollback drills, real-device qualification of all eight quarantine providers, physical USB/NFC YubiKey ceremonies, and **Stage A3** / **Stage A4** drills for the separate privileged `spud-execd` containment path (keep `spud-execd` off) |
| Gated, held by default | Offline Stage A4 helpers for `collect_evidence` and `exact_undo_fix`. Library code only: each needs a verified lease or Q2 hold and a fresh owner hardware approval, no shipped program runs them, and they never act on their own |
| Unavailable | Native Windows and macOS sensors ([upcoming](docs/UPCOMING-UPDATES.md)). Browser passkey device sign-in (passkeys unlock Admin Mode only today). No independent third-party security audit has been completed |

## Still needed (after v1.1.0)

SpudGuard `v1.1.0` ships signed self-update and opt-in auto-update, OAuth PKCE/Device sign-in,
browser WebAuthn ES256 Admin Mode unlock with hardware-key quarantine guards, inline zero-JS SVG QR
pairing, forced-command `spudd repair-door`, 14-binary signed bundles, multi-host network sensor
correlation, shell AST and AI-agent harness inspection, and portable offline case bundles.

It is still an actively evolving core, not a finished or externally audited product. Here is what
is **still needed** next — scope and timing can change, and [Upcoming updates](docs/UPCOMING-UPDATES.md)
tracks the full list:

| Area | Still needed |
|---|---|
| **Live qualification, soak receipts & real-device proof** | Clean-machine install and 7-day fleet sensor soak receipts within the 32 MB / 0.5-core target; live clean-machine `spudctl update` and automatic-rollback drill; live phone-camera QR pairing and physical USB/NFC YubiKey WebAuthn checks; real-hardware proof of all eight quarantine providers (UniFi, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, Linux `nftables`, signed webhook) plus a failed-release drill |
| **Wire v1.1.0 library modules into live collectors** | Connect the unit-tested `spud-netsensor` TLS JA4/QUIC and passive L2 anomaly detectors, `spud-agent` `/proc/net/arp` MAC-flip monitor, `spud-feeds` loopback OTLP log receiver, and `net_conn` → `posture_pack` export into live daemon config and health views with measured RSS/CPU fits |
| **Richer action playbooks & pending console integrations** | Action playbooks for scenarios still in shadow only (data exfiltration, C2 contact, rogue device, backup tampering); owner-authored action playbooks; an owner **Quarantine now** button; and wiring the brief receipt, full provider picker, pending draft viewer, local-time console controls, live manager posture-pack reading, and handset notification receipt probes |
| **Full passkey sign-in & Stage A3/A4 containment** | Browser passkey device sign-in (extending beyond Admin Mode unlock), short-code sensor enrollment, YubiKey recovery and ceremony helpers, **Stage A3** physical FIDO2 approvals, and **Stage A4** isolated disposable-machine drills for `spud-execd` (`collect_evidence` and `exact_undo_fix` remain held) |
| **Packaging, installer & gateway backups** | Signed guided Linux installer toolkit and `.deb` / `.rpm` distribution packages; bundling the `sg-table-load` helper script alongside the 14 ELF binaries; including the gateway store in daily backups |
| **Native Windows & macOS sensors** | Native Windows (`spud-win-agent`) and macOS (`spud-macos-agent`) endpoint sensors using the same mTLS gateway and 32 MB / 0.5-core budget |
| **Line 4 cyber specialist & companion tools** | A fourth escalation tier backed by a dedicated cybersecurity model — planned via the [Blackfrost AI](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) — plus optional companion tools (Prometheus exporter, TUI console, read-only MCP server, offline forensic verifier, configuration linter, syslog bridge, signed threat packs) |
| **Independent third-party security audit** | An external security audit and follow-up verification (internal and AI-assisted code reviews do not replace independent third-party assurance) |

Already available separately: the standalone read-only, advisory FXBot plugin
([`ThePotatoLordsLaboratory/fxbot-plugin-spudguard`](https://github.com/ThePotatoLordsLaboratory/fxbot-plugin-spudguard))
is listed in FXBot `0.16.0+` under **Plugins → Browse → Listed**.

> **Want something added or improved?** Open a pull request (or an issue) for any playbook, network-host driver, sensor collector, QR/hardware-key workflow, or fix you want to see — we'll review it and see what we can do!

## Safety rules

- Use only on systems you administer. Keep your existing defenses in place.
- Keep the console private. A session, an admin unlock, a case answer and an approval are distinct.
- Review egress before enabling optional services. Inspect even sanitized exports before sharing.
- A model cannot sign, execute or schedule a response. Only in **Live** mode can an action playbook
  you enabled quarantine an allowlisted host on a Line 2 `suspicious` reading, and **Emergency
  stop** halts it. Missing evidence cannot grant permission.
- Back up and rehearse restoration of **both** manager and gateway before upgrading.

## Try it

### 1. Look around first (60 seconds)

From the repository root, generate a static tour from synthetic data. The first Rust build can
take longer than a minute. Open the printed folder’s `index.html` and compare the quiet and
waiting case lists. No sensor, account or running service is needed.

```sh
cd rust
cargo run --locked -p spud-console --example console_preview
```

For the authenticated server demo, run this from `rust/`. It creates an owner-only temporary
directory. Keep it until you stop the server, then remove its two files and the directory.

```sh
umask 077
demo=$(mktemp -d)
openssl rand -hex 32 > "$demo/token"
printf 'bind = "127.0.0.1:8611"\ntoken_file = "%s/token"\n' "$demo" > "$demo/console.toml"
printf 'Demo directory: %s\n' "$demo"
cargo run --locked -p spud-console --bin spud-console -- --config "$demo/console.toml" --demo
```

In a second terminal, change into that directory. This keeps the token out of the command line.

```sh
printf 'Authorization: Bearer %s\n' "$(cat token)" | curl --fail --header @- http://127.0.0.1:8611/
```

## Verified release install

Signed Linux bundles for `x86_64` and `aarch64`, built for glibc 2.39 or newer, are on this
repository's [Releases page](https://github.com/ThePotatoLordsLaboratory/spudguard/releases). Each
release has the archives, `SHA256SUMS` and `SHA256SUMS.sig`, signed with the project's release key:

| Release key | Value |
|---|---|
| Principal and namespace | `spudguard-release` |
| Fingerprint | `SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4` |

Cross-check that fingerprint in both places it is published: [SECURITY.md](SECURITY.md#release-signing-key)
in this repository and the release notes on the Releases page. In a fresh directory holding
your archive, `SHA256SUMS` and `SHA256SUMS.sig`, run this in Bash on the target machine:

```bash
cat <<'EOF' > allowed_signers
spudguard-release namespaces="spudguard-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHFZp2ve7ckZBnmjzUFW8F8mvTtDF33Sb1VY1Np3Khg5
EOF
archive="spudguard-v1.1.0-$(uname -m)-unknown-linux-gnu.tar.gz"
ssh-keygen -Y verify -f allowed_signers -I spudguard-release -n spudguard-release -s SHA256SUMS.sig < SHA256SUMS &&
  awk -v f="$archive" '$2 == f && NF == 2 { n++; row=$0 } END { if (n != 1) exit 1; print row }' SHA256SUMS |
  sha256sum --check --strict - &&
  echo "VERIFIED: $archive"
```

Proceed only if it prints `Good "spudguard-release" signature`, **your exact archive** reports `OK`
and the last line is `VERIFIED`. Anything else, stop: do not unpack the archive. To see the
fingerprint of the key you just wrote, run `awk '{print $3, $4}' allowed_signers | ssh-keygen -lf -`.
Existing installations running `v1.1.0` or later can check and preview signed upgrades with
`spudctl update check` and `spudctl update apply --plan` (and view status at `/updates`; automatic
updates stay off by default).
[Unpack and install](docs/public/GETTING-STARTED.md#a-use-the-release-glibc-239-or-newer).

## Build from source

From a verified source checkout, use Rust 1.99 or newer (CI targets 1.99.1) and a C compiler
(`cc`, from `gcc` or `clang`): the build compiles the bundled SQLite and `ring` from source.

```sh
cd rust
cargo build --workspace --release --locked
```

Look under `rust/target/release`. Follow [Getting started](docs/public/GETTING-STARTED.md) for service setup.

## Documentation

| Guide | What it covers |
|---|---|
| [Documentation index](docs/INDEX.md) | Every guide, by task |
| [Getting started](docs/public/GETTING-STARTED.md) | First sensor, one model investigator, verification and rollback |
| [Guided Linux install](docs/public/LINUX-INSTALL.md) | The installer toolkit (not yet among the v1.1.0 release assets), roles, removal and recovery |
| [Device access](docs/public/DEVICE-ACCESS.md) · [Windows access and coverage](docs/WINDOWS-ACCESS-AND-COVERAGE.md) | Phone, iPad and desktop access over a private connection, and what a Windows PC shows |
| [Recommendations](docs/public/RECOMMENDATIONS.md) | Hardware, recommended models (Hugging Face), notifications and backups |
| [Optional configuration](docs/public/CONFIGURATION.md) | Admin unlock, playbooks, bridges, quiet hours and black-box commands |
| [Approval methods](docs/public/APPROVAL-METHODS.md) · [Passkey preview](docs/public/PASSKEY-SETUP.md) | Credentials and their limits |
| [System state](docs/SYSTEM-STATE.md) · [Operator checks](rust/crates/spudctl/OPERATOR-CHECKS.md) | What runs, what needs qualification and what to check by hand |
| [Scenario action playbooks](docs/SCENARIO-ACTION-PLAYBOOKS.md) | The sixteen scenarios and safety limits |
| [Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md) | Opt-in quarantine: Trial, Learning and Live, allowlist, protected infrastructure, emergency stop, eight network host providers, action playbooks and release. Off by default |
| [Operator field manual](docs/runbooks/README.md) · [Incident runbooks](docs/runbooks/INCIDENT-RUNBOOKS-16-SCENARIOS.md) · [Troubleshooting](docs/runbooks/OPERATIONS-TROUBLESHOOTING.md) | What to do for each of the sixteen scenarios, and when something stops |
| [Hardware and sizing](docs/runbooks/HARDWARE-AND-SIZING.md) · [Router integrations](docs/routers/ROUTER-INTEGRATIONS.md) | Budgets and capacity, and flow export from OPNsense, pfSense, OpenWrt, MikroTik and UniFi |
| [FXBot integration](docs/FXBOT-INTEGRATION.md) | Set up FXBot, OpenClaw or an HTTPS webhook as the advisory Line 3 external agent, and its security checklist |
| [AI review](docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md) · [Verdict v2 format](docs/VERDICT-CONTRACT-V2.md) | Review stages and validated answers. The v2 format is for sites that select version 2. The default is v1 |
| [Roadmap to release](docs/ROADMAP-TO-RELEASE.md) | The thirty steps that led to this release and remaining gates |
| [Upcoming updates](docs/UPCOMING-UPDATES.md) | What is still needed after v1.1.0: live qualification and soak receipts, wiring library-only collectors, richer playbooks, full passkey sign-in, packaging, native Windows/macOS sensors, Line 4 and companion tools |
| [Share sanitized cases](docs/COMMUNITY-CASES.md) · [Community cases folder](community-cases/README.md) | Prepare one case or a batch of up to 5,000 for sharing in the console, review it, and share it to improve rules, routine baselines and playbooks |
| [Contributing](docs/public/CONTRIBUTING.md) · [Security policy](docs/public/SECURITY.md) | Development and private reporting |

## Share your playbooks

Have you written a scenario, a trigger pattern, a custom pack or a runbook that works on your network?
Please share it, so that other operators can use it too. There are two ways:

1. **Open a Playbook Submission issue.** The [Share or propose a playbook](.github/ISSUE_TEMPLATE/playbook-submission.yml)
   form takes a scenario, its signals and a sanitized JSON or TOML pack. You do not need Git.
2. **Send a pull request.** Follow the playbook checklist in the
   [pull request template](.github/PULL_REQUEST_TEMPLATE.md).

Use synthetic data only: reserved addresses such as `192.0.2.10` and names such as `host1.example.test`,
with no personal IPs, hostnames or credentials. Keep the shadow-only boundary: a pack may only tighten,
and new scenarios are advisory. Check the pack in the `/playbooks` dry run first. See
[Scenario action playbooks](docs/SCENARIO-ACTION-PLAYBOOKS.md#share-your-playbooks) and [Contributing](CONTRIBUTING.md#share-your-playbooks).

## Share sanitized cases

A false positive, a routine job, a real attack or a playbook outcome from your network can teach
SpudGuard something that helps everyone. Sharing is **100% opt-in**: SpudGuard has no telemetry and
never uploads a case. You export one case, or a `.jsonl` batch of up to 5,000, read it, and post it
yourself.

1. **Open a Share a Sanitized Case issue.** The [community case form](.github/ISSUE_TEMPLATE/community-case-share.yml)
   takes the case type, your ruling and your reviewed export. You do not need Git.
2. **Send a pull request** that adds the file under [`community-cases/`](community-cases/README.md).
   A batch export always goes this way.

See [Share sanitized cases](docs/COMMUNITY-CASES.md) for what the sanitizer removes, what it cannot
catch and what maintainers do with a case. For how a quarantine runs and ends, see
[Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md).

## Project layout

<img src="assets/icon.svg" width="22" height="22" alt=""> The [Rust workspace](rust/Cargo.toml) has 23 crates.

| Crate | Responsibility |
|---|---|
| `spud-agent` | Linux endpoint sensor, durable spool and black box |
| `spud-netsensor` | Host network metadata |
| `spud-flow` | IPFIX, NetFlow v9 and daily summaries |
| `spud-feeds` | Router, storage and DNS inputs |
| `spudd` | Manager, gateway and live console entry points |
| `spud-ingest` | Event normalization |
| `spud-detect` | Deterministic detection |
| `spud-intel` | Local threat lists and software matching |
| `spud-ai` | Model profiles, provider sign-in and advisory review |
| `spud-cases` | Cases, retention, archive and sanitized export |
| `spud-console` | Pages, charts, sessions and operator requests |
| `spud-notify` | Notifications and quiet-hour decisions |
| `spud-backup` | Snapshots, restore drills and confidence checks |
| `spudctl` | Operator tools and sensor setup |
| `spud-response` | Response policy and scenario limits |
| `spud-remediate` | Remediation catalogue and policy |
| `spud-execd` | Separate privileged tools, unqualified for production |
| `spud-labgate` | Scoped SSH access for test environments |
| `spud-core` | Durable work queue and hash-chained log |
| `spud-proto` | Shared types and strict parsing |
| `spud-store` | SQLite and private state access |
| `spud-wire` | Sensor transport protocol |
| `spud-sys` | Linux system calls and the narrow unsafe boundary |

## License

[Apache License 2.0](LICENSE) · [Third-party dependency inventory](THIRD-PARTY-NOTICES.md) · [Third-party licence texts](THIRD-PARTY-LICENSES.txt) · [Contributing](CONTRIBUTING.md)
