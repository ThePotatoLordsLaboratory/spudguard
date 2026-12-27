# SpudGuard system state

**What version 1.4.0 contains, and how far along each part is.** Where a page disagrees with the
code, trust the code.

SpudGuard is a private network and endpoint defence system in Rust. **Sensors** send records to a
**gateway** and **manager** on one always-on machine. The manager decides what becomes a case, a
**model** may give advice, and the owner reads it all on a console.

## How to read a status

| Word | Means |
|---|---|
| **Planned** | Written down. No code. |
| **Built** | Code and tests exist. No running program calls it yet. |
| **Off by default** | A running program has it, and does nothing until you configure it. |
| **Core** | Present in the release source. Measure and verify locally. |
| **Qualified** | Passed its acceptance check on real hardware, or a disposable stand-in. |

## The main parts

| Part | State |
|---|---|
| Sensors | **Core.** Each keeps its own durable spool. An optional black-box journal keeps a local, append-only evidence ring. |
| Gateway and manager | **Core.** Two separate `spudd` processes: the gateway takes records over pinned mutual TLS 1.3; the manager decides, stores and seals. |
| Network summaries | **Core.** The flow collector writes five-minute slots. A separate tool makes the daily report. |
| Console | **Core.** The example listens on `127.0.0.1` only. The authenticated console reads manager files and can submit answers and authorized settings requests. Optional bridges can contact other services. It cannot approve, apply or release a containment. Network host quarantine, below, is a separate opt-in. |
| Console, through v1.4.0 | Server-rendered pages include the daily brief (`/brief`), every machine (`/machines`), read-only `/updates` status, `/settings/passkey` WebAuthn ES256 Admin Mode ceremony, inline zero-JS SVG QR codes for phone pairing and sensor gateway setup, and a read-only approval helper that shows what to type and where. Sign-in from a phone or browser is **off by default**; with it on, each device has a name and can be signed out by itself. |
| Model review | **On trial.** Budgeted and permit-gated. Advice alone changes nothing. |
| Response and remediation | **Shadow only.** For `[actions]` and the scenario playbooks, the manager records what it *would* do, and blocks, isolates or fixes nothing. Containment by the separate program `spud-execd` is [not qualified](#not-qualified-or-preview-only). |
| Network host quarantine | **Off by default.** With the console's `allow_quarantine_actions`, **Actions & Quarantine** offers Trial (the default, never acts), Learning (dry-run "would act" records only) and Live, an empty per-host allowlist, protected infrastructure, the emergency stop, eight network host providers and four action playbooks. Line 3's confined tools need a repair door in the site's `quarantine-site.json`. Prove each network host in Learning on your own equipment before Live. [Guide](NETWORK-HOST-QUARANTINE.md) |

## Operator features

The [configuration guide](public/CONFIGURATION.md) lists the inputs and permissions.
Admin unlock is session-bound. It enables selected requests until it is locked, the device signs out or is revoked, or the session ends. A sign-in lasts 14 days, and for all of it the device may answer, change settings and use Admin Mode.
Check recorded outcomes independently of a form’s confirmation.

| Available in the source | Boundary |
|---|---|
| `/models`, model and layer requests, connection tests | 38 catalogue profiles with browser PKCE and device OAuth sign-in across built-in and custom public-client OIDC providers (`POST /models/studio/save-app`), selectable on Lines 1, 2 and 3 (advice-only). Expanded provider picker still pending. |
| `/playbooks`, pack diff and sanitized export | Sixteen scenarios and a 64 KiB TOML or JSON limit. Saved overrides still need proof of use in shadow evaluation. |
| Away and Maintenance, routine drafts, sensor enrollment sheet | Time-limited context, a proposal and setup instructions. No unattended enrollment or new routine. |
| Quiet hours, test notification, case export, backup confidence | UTC windows, explicit tests, linkable sanitized files and a bounded check. Verify actual delivery and rehearse restoration. |
| Storage and audit commands | Inspect reported storage and queue a bounded random pull. Check returned evidence separately. |

The Black & Ivory look (three finishes, three accents, Live or Paused motion), live sensor
CPU and RSS beside each sensor's budget, resource-plan editing, editable calls per hour, 1-tap
rulings on Needs you, Ask Line 3 (Auto-decide) with the case's full network context (only secrets
masked), the Network & connection evidence fold with offline IP location (built-in scope, region
and port labels; optional local `.mmdb` files), Prepare a case for sharing and Community batch
share (1 to 5,000 sanitized cases as one `.jsonl` file) are wired. The quiet-day trigger is wired and off by default. Storage meters, the brief receipt,
pending draft viewer, local-time controls, status indicators and first-run readiness list await
integration verification. No independent external security audit has been completed.
`exact_undo_fix` and `collect_evidence` are held: offline Stage A4 helpers exist as library code,
behind a verified lease or Q2 hold and a fresh owner hardware approval, and no shipped program
runs them.

## Off by default

### You can turn these on

| Feature | Turned on by | What it does |
|---|---|---|
| Machine-speed behaviour | `[detection] enable_agentic_correlation` | A finding opens or raises a case. Evidence only. |
| Canary alerts | `[detection] enable_internal_canary_alerts` | A touched canary becomes a case. Needs sensor canaries and `[feeds.agents] cases`. |
| Attack-step chains | `[detection] enable_cross_source_chains` | Steps of an intrusion on one machine open or raise a case. Evidence only. Needs `[feeds.agents] cases`. |
| Flood counts | `[detection] enable_ingest_burst_rollup` | Exact counts of floods in the health record. Nothing is folded or dropped. Needs `[feeds.agents] cases`. |
| Sensor canaries | `[canary]` in the sensor's settings | Inert honeyfiles and connect-only decoy ports. Not measured on a real host. |
| Sensor ARP MAC-flip watch | `[arp_watch]` in `spud-agent` settings | Watches `/proc/net/arp` for gateway/peer MAC changes and spools normalized `spud-arp-watch` records. Off by default. |
| Sensor listener posture export | `[posture_export]` in `spud-agent` settings | Periodically writes atomic `0600` posture snapshots from `/proc/net/tcp*`. Off by default. |
| Flow-summary reply escalation & Line 2 settle delay | `[feeds.flow_summary]` (`path`, `settle_seconds`) and `[playbooks]` in `site.toml` | Reads `spud-flowd` `conversations.jsonl` strictly read-only (`0700`/`0600` or `2750`/`0640` shared custody), escalates inbound probes with host replies into `manager_playbook_escalations` (`high`/`critical` offline Threat Alert Summary cards), and waits for slot flush before Line 2 reviews medium/low gateway/flow cases. Off by default. |
| Dry-run UniFi Local API blocklist adapter | `spudd::unifi_block` (`ExecutionMode::DryRun` default) | Fail-closed timed external IP/narrow-CIDR blocking and read-before-write port-forward pause/resume behind `CompositionGate` and pinned TLS. Library module; dry-run by default. |
| Sensor fileless & module watch | `[proc_watch]` in `spud-agent` settings | Pure safe-Rust bounded sweeps of `/proc/<pid>/exe` (`memfd:`, `(deleted)`, `/dev/shm`/`/tmp` exec), `/etc/ld.so.preload`, and `/proc/modules`, wired into `spud-ingest` and `spudd` rules. Off by default. |
| Sensor persistence watch | `[persistence_watch]` in `spud-agent` settings | Curated SHA-256 baseline diff of systemd units/generators, cron, sudoers, PAM, sshd config, `/etc/profile.d`, `/etc/rc.local`, and explicit `authorized_keys_paths` without transmitting file contents. Off by default. |
| Loopback OTLP log receiver & manager tail | `[otlp]` in `spud-feedsd` and `[feeds.otlp]` in `spudd` | Loopback-only `/v1/logs` HTTP/1.1 JSON receiver with `0600` bearer token, secret redaction, and bounded drain to `otlp.jsonl`, tailed into `spudd` with durable timestamps. Off by default. |
| Firewall logs in `spud-feedsd` | `[firewall]` in `spud-feedsd` settings | Parses OPNsense/pfSense `filterlog`, MikroTik, and Linux `nftables`/`iptables` logs into `firewall.jsonl`. Off by default. |
| Shell AST evidence in `spudd` | `[detection] enable_shell_ast` | Evaluates bounded POSIX shell pipelines for obfuscated/reverse-shell patterns. Evidence only; off by default. |
| Extended network sensor sidecar & manager tail | `extended_records` in `spud-netsensord` and `extended_path` + `enable_extended_alerts` in `spudd` | Opt-in sidecar JSONL emitting TLS JA4 / TLS 1.2 cert-flags, QUIC Initial metadata, and passive L2 ARP/DHCP/RA anomaly records, tailed into `spudd`. Live `CAP_NET_RAW` capture RSS/CPU still needs host qualification. |
| Live posture polling | `[intel] posture_report_output` and `posture_poll_seconds` in `site.toml` | Periodically compares exported listener posture snapshots against declared packs and writes atomic reports. Off by default. |
| Threat-Brief and Early-Signal bundles | `[intel]` manifests in `site.toml` | Offline files, taken up without a restart. No rule, verdict or action reads them. |
| Daily device profiles, GeoIP/ASN | `spud-network-summary` flags | Offline context in the daily report. |
| Scheduled reports | `spudguard-backup-posture-refresh.timer`, `spudguard-custody-audit-refresh.timer`, `spudguard-notification-backlog-refresh.timer` | Keep `/backups/posture`, `/custody` and `/notifications/backlog` up to date, each through a `.service` of the same name. Readiness and recovery have no timer, by design: they rest on facts a person checked. |
| Checks before the first model | `[ai_layers] enable_hybrid_line1_guard` | Fixed rules send a serious or doubtful case past line 1, straight to line 2. They can withhold a routine call, never make one. Needs `[review.front]`. **Not qualified.** |
| [Scenario action playbooks](SCENARIO-ACTION-PLAYBOOKS.md) | `[ai_layers] enable_scenario_playbooks_shadow` | **Shadow only.** Records what the catalogue would say about a case line 2 reviewed. Proposes nothing live and applies nothing. Needs `[review]`. **Not qualified.** |
| [Blast-radius circuit breaker](../rust/crates/spud-execd/INSTALL-CONTRACT.md) | `circuit_breaker` in `spud-execd`'s `quarantine.json` for leases, `/etc/spudguard/block-breaker` for address blocks | `BreakerGate` limits how much containment one machine may start, and stops it after failures until a person resets it. A release never waits for it. **Not qualified.** |

**Opt-in console pages.** Each stays a plain 404 until its owner-private file is configured. They
are GET-only reports of recorded files, never live checks:

| Page | Shows |
|---|---|
| `/updates` | Signed self-update status, installed vs latest version, default-off auto-update policy and history (`spudctl update`) |
| `/release-impact` | What a release changes and what each machine still needs |
| `/integrations` | Selected sources, their owners and what each may do |
| `/ai-budget` | What the models were shown, used and cannot tell |
| `/export/report.html` | A sanitized report to print |
| `/notifications/backlog` | Where each notification stands |
| `/readiness` | Whether an action may be put to the owner, and whether an incident is over |
| `/backups/posture` | What the backups are shown to be, and who controls them |
| `/posture` | Where a host differs from what the owner declared |
| `/custody` | Whether stored cases are whole, and what was not checked |

### Operator checks: run by hand with `spudctl`

All six are offline. They sign, approve, execute and release nothing.
[Full reference](../rust/crates/spudctl/OPERATOR-CHECKS.md).

| Command | Answers |
|---|---|
| `readiness-check` | May this action be put to the owner at all? |
| `recovery-check` | Is the incident over, stolen credentials included? |
| `canary-check` | Is this sensor's canary section valid? |
| `backup-posture-check` | Are the backups restore-proven, current and independently held? |
| `backup-restore-drill` | Does this archive really restore? (into an empty directory) |
| `case-custody-audit` | Are the stored cases whole? |

### Built: no running program calls these yet

| Code | Still needed |
|---|---|
| Handset probe | A caller. Until then SpudGuard never claims that a message reached your phone. |

### Not qualified, or preview only

| Part | Where it stands |
|---|---|
| Containment (`spud-execd`) | Opt-in, and **not qualified** on production hardware. First complete Stage A3 (physical FIDO2 approvals) and Stage A4 (isolated containment drills) [on your own hardware](public/GETTING-STARTED.md#6-approvals-and-containment). |
| Phone passkeys | **Preview only.** They [cannot approve anything yet](public/PASSKEY-SETUP.md). |

## Before you upgrade or roll back

| Boundary | What to do |
|---|---|
| **Settings are strict.** An older build refuses a file with a key it does not know. | Remove the new sections and keys **before** starting the older build. |
| **A store may move forward one way.** An older build may be unable to read it back. | Back up **both** the manager and the gateway stores first. Going back means restoring both, without what arrived in between. |
| **`gateway-add-floors` needs a store this build has adopted.** Otherwise it answers `detection_checkpoint_binding`. | Start the new gateway once, stop it, then run the command. |
| **An unfinished `gateway-add-floors` blocks `gateway-enroll` and `gateway-revoke`** (`floor_pending_intent`). | Finish it first. |

## Standing limits

| Limit | Rule |
|---|---|
| Sensor memory | `32 MB` combined resident memory is the design target (32,000,000 bytes). Measure it on your own machine. |
| Sensor CPU | `0.5` core on average. |
| Authority | Intelligence, posture and acknowledgement data carry `Authority::None`: they inform a person and permit nothing. |
| Containment | None is automatic until it is qualified. Every action class starts in shadow. |
| Doubt | A fact that was not supplied counts as the unsafe answer. Inspect gap and failure counters. |
| Privacy | Your evidence, receipts and site values stay out of the public tree. |

**More:** [every crate](../README.md#project-layout) ·
[how the manager fits together](../rust/crates/spudd/LIVE-ARCHITECTURE.md) ·
[site settings](../rust/site.example.toml) ·
[sensor canaries](../rust/crates/spud-agent/docs/CANARY.md)
