# Changelog

## 1.4.1 - 2026-12-27

Hardening and maintenance release adding opt-in cross-user fileless execution detection via `spud-rootwatch` while keeping `spud-agent` strictly under `ProtectProc=invisible`, wiring opt-in keyless dry-run `[unifi_block]` receipt recording into manager playbooks, and absorbing Rust/CI dependency updates. All new watchers and adapters remain **off or dry-run by default**.

### Cross-user fileless detection & dry-run gateway containment (`spud-agent`, `spudd`)

- **Opt-in `spud-rootwatch` cross-user `/proc/<pid>/exe` scanning (`spud-agent::rootwatch_proc`, `spud-rootwatch-proc.conf`):** Adds bounded zero-unsafe cross-user `/proc/<pid>/exe` scanning (`memfd:`, `(deleted)`, `/dev/shm/`, `/tmp/`, `/var/tmp/`) to `spud-rootwatch`, writing SHA-256-sealed `/run/spud-rootwatch/proc.v1` (`<= 64 KiB`, `0640`, never reading `environ`, `cmdline`, or `mem`). Ships opt-in systemd drop-in `units/spud-rootwatch-proc.conf` (`ProtectProc=default` + `CAP_SYS_PTRACE` with seccomp blocking `@debug`, `ptrace`, `process_vm_*`, and cross-process signals) and opt-in `[proc_watch] use_rootwatch_proc = true` stat-cached custody-checked ingestion in `spud-agent`, keeping `spud-agent.service` strictly isolated under `ProtectProc=invisible`.
- **Opt-in dry-run `[unifi_block]` manager wiring (`spudd::unifi_block`, `site`, `playbook_shadow`):** Wires `[unifi_block]` (`enabled = false`, `mode = "dry_run"` default) into `SiteConfig` and `playbook_shadow::record`, adds `GET`-only `verify_managed_group_readonly` and pure-offline `plan_dry_run_block` persisting auditable `dry_run=1, executed=0` receipts into a lazily created bounded `manager_unifi_block_receipts` table (cap 512 rows, zero schema impact when disabled). Offline `dry_run` mode requires no API key file on disk, while `live` mode and live/read-only API calls continue to fail closed without a pinned owner-only API key.

### Dependencies & CI hygiene

- Upgrades `rusqlite` to `0.44.0`, `rand` to `0.10.5`, `tokio` to `1.55.0`, `ssh-key` to `0.7.1`, `uuid` to `1.30.0`, `libc` to `0.2.192`, `thiserror` to `2.0.24`, and `google/osv-scanner-action` to `2.8.1`, reducing `Cargo.lock` by 8 duplicate/transitive crates (`360` -> `352`) with updated third-party license notices.

## 1.4.0 - 2026-12-26

Feature and reliability release connecting flow conversation summaries into manager playbooks and Line 2 review evidence, adding high-priority playbook escalation alerts with offline Threat Alert Summary cards, adding clean-room defensive algorithm libraries across five crates, adding a dry-run-by-default UniFi Local API containment adapter, and updating Rust dependencies (`getrandom 0.4.4`, `tower-http 0.7.1`, `ssh-key 0.7.0`, `p256 0.14.0`, `nix 0.32.0`). All new collectors, adapters, and response features remain **off or dry-run by default**.

### Flow-confirmed inbound escalation, settle delay & escalation alerts (`spudd`, `spud-flow`, `spud-feeds`, `spud-intel`)

- **Flow-summary reply detection in playbooks (`spudd::flow_reply`, `[feeds.flow_summary]`):** Reads `spud-flowd`'s `conversations.jsonl` strictly read-only to evaluate `Check::NoReplySeen` and `Check::InboundSingleTouch`, escalating listed/reputation inbound probes to `Outcome::Now` whenever return packets (`flow_reply_seen`) or repeated touches (`flow_multiple_touches`) are observed while refusing to auto-close incomplete or overflowed slots (`flow_coverage_incomplete`).
- **Shared `2750`/`0640` conversation-summary custody (`spud-flow`):** Extends `WholeLineFile` and `read_tail` with `SummaryParent` so `spud-flowd` accepts `SharedOutputDir` (`2750` setgid directory / `0640` group-readable files, matching `spud-flow-out`) across restarts and log rotations while keeping `0700`/`0600` as default and refusing looser permissions (`0750`, `0755`, `2770`, `0660`).
- **High-priority escalation alerts & offline Threat Alert Summary cards (`spudd::escalation_alert`, `spud-intel::alert_summary`):** Persists `Outcome::Now` escalations into a bounded additive `manager_playbook_escalations` table (`high`/`critical`, cap 512 rows) carrying offline JSON + plain-text Threat Alert Summary cards (`Authority::None`) that honestly distinguish `blocked` vs `detected_only_not_blocked` and `reply_observed` vs `no_reply_observed`.
- **Post-flush flow settle delay for Line 2 (`[feeds.flow_summary] settle_seconds`):** Optionally holds medium/low non-agent gateway and flow cases (default `0`, cap `600` seconds; never delays high/critical or sensor cases) until `spud-flowd` flushes its covering slot, and injects `flow_inbound_touches`, `flow_reply_flows`, and `flow_reply_packets` into Line 2 `network_context`.
- **Class-200 UniFi IPS enforcement context (`spud-feeds::unifi`):** Adds `spudguard.gateway-ips-context.v1` (`IpsEnforcementReading`, `ips_context_record`, `ips_context_record_ok`) to extract `blocked` vs `detected` enforcement actions (fail-closed on unknown/conflicting keys), destination client MAC, source/destination zones, and bounded sorted `extension_keys` (key names only) without altering `unifi-cef-v1` or `spudguard.gateway-event-context.v1`.
- **Dry-run UniFi Local API blocklist & game-forward adapter (`spudd::unifi_block`):** Fail-closed adapter for timed external IP/narrow-CIDR blocking (`>= /24` IPv4, `>= /48` IPv6, `60..=86400s` TTL, protected-IP refusal) via a managed firewall address group and read-before-write port-forward pause/resume. Defaults strictly to `ExecutionMode::DryRun`, routes through `spud-ai`'s pinned-TLS HTTP client with SHA-256-pinned owner-only API keys in `Zeroizing`, and enforces `CompositionGate` with zero new Cargo dependencies.

### Clean-room defense algorithms (`spud-flow`, `spud-store`, `spud-ai`, `spud-response`)

- **Two-sided Page–Hinkley / CUSUM + surprise-momentum detector (`spud-flow::regime_shift`):** Bounded non-stationary regime-shift detector for central subnet/endpoint baseline drift and alert-fatigue suppression.
- **`AdHash256` integrity accumulator & signal-fenced atomic `REDO` publisher (`spud-store::atomic_redo`):** `O(1)` order-independent accumulator (explicit unkeyed boundary + RFC 2104 keyed HMAC-SHA256 helper) paired with `SignalFd`-fenced `.pending-redo` crash-safe multi-file publication.
- **Anytime Bernoulli sampling monitor (`spud-ai::audit_sample`):** Randomized inspection monitor providing Horvitz–Thompson estimates, Azuma–Hoeffding upper confidence bounds, and ~10x tighter exact zero-failure supermartingale bounds.
- **Static capability lattice & transitive taint-flow gate (`spud-response::composition_gate`):** Executor-safe (`#![forbid(unsafe_code)]`, `grants_execution_authority() == false`) playbook composition checker blocking transitive `ReadSensitive -> ExternalIo` escalation and unverified state writes.

### Dependencies & CI hygiene

- Upgrades `etherparse` to `0.21.2` (fixing `RUSTSEC-2026-0720` and `RUSTSEC-2026-0721`), `getrandom` to `0.4.4` (migrating all workspace calls to `getrandom::fill`), `tower-http` to `0.7.1`, `ssh-key` to `0.7.0`, `p256` to `0.14.0`, `nix` to `0.32.0`, and refreshes `THIRD-PARTY-LICENSES.txt` / `THIRD-PARTY-NOTICES.md` across all 360 crates (resolving `RUSTSEC-2023-0071`, `RUSTSEC-2026-0387`, `RUSTSEC-2026-0720`, and `RUSTSEC-2026-0721`).
- Updates `.github/dependabot.yml` with explicit ignores for upstream-blocked major/minor splits (`signature 3.x`, `sha2 0.11`, `hmac 0.13`, `maud 0.28`) and aligns GitHub Actions PR labels.

## 1.3.0 - 2026-12-19

Feature, defense-depth, and supply-chain hardening release wiring five built-in collector/analysis modules end-to-end into `spud-feedsd` and `spudd`, adding two pure-safe-Rust Linux fileless and persistence watchers on `spud-agent`, and adding automated CI dependency scanning (`osv-scanner` + Dependabot) and a dedicated privacy policy. All new collectors and detectors stay **off by default**.

### Linux fileless & persistence defense (`spud-agent`, `spud-ingest`, `spudd`)

- **Opt-in `[proc_watch]` collector (`spud-agent`, `#![forbid(unsafe_code)]`):** Sweeps `/proc/<pid>/exe`, `/etc/ld.so.preload`, and `/proc/modules` under strict byte, wall-time, and cardinality budgets with resumable `ReadDir`/metadata continuation, process-identity `(dev, ino)` + `exe` binding across pauses (preventing PID-reuse metadata misattribution), original `observed_ms` preservation, chunk-aligned module cap handling, and full-baseline unloaded-module cooldown reconciliation. Flags `memfd:` fileless processes, `(deleted)` executables, `/dev/shm`/`/tmp`/`/var/tmp` execution, `ld.so.preload` tampering, and newly loaded or reloaded kernel modules.
- **Opt-in `[persistence_watch]` collector (`spud-agent`, `#![forbid(unsafe_code)]`):** Silently baselines curated Linux persistence targets (systemd units and generators, cron, sudoers, PAM, sshd config, `/etc/profile.d`, `/etc/rc.local`, and explicit `authorized_keys_paths`) using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` chunked SHA-256 hashing without ever transmitting file contents. Protects baseline entries against TOCTOU races, unreadable paths, and symlinked roots, and defers unrelated cooldown-suppressed baseline updates until all alert chunks admit cleanly.
- **End-to-end normalization and rules:** Adds typed `spud-proc-watch` and `spud-persistence-watch` decoders in `spud-ingest` and 7 `SensorFinding` rules in `spudd` (preserving default and black-box built-in playbook SHA-256 hashes).

### Last-mile manager & feed wiring (all opt-in, off by default)

- **Firewall logs in `spud-feedsd`:** Wires `spud-feeds::firewall_log` into live `firewall.jsonl` collection.
- **Shell AST evidence in `spudd`:** Wires `spud-detect::shell_ast` behind `[detection] enable_shell_ast = true` (evidence-only, no automatic actions).
- **Network sensor extended alerts in `spudd`:** Tails `spud-netsensord`'s `extended.jsonl` (`extended_path` + `enable_extended_alerts = true`) with strict L2/TLS JA4/QUIC Initial cross-field and `MAX_FRAME_BYTES` validation and backpressure-safe cursor commits.
- **AI-agent OTLP telemetry in `spudd`:** Tails `spud-feedsd`'s loopback `otlp.jsonl` (`[feeds.otlp]`) with secret redaction, exact producer/consumer schema alignment, and content-bound durable fallback timestamps in `follow.sqlite` that survive crash/append/restart cleanly.
- **Live posture polling in `spudd`:** Polls exported listener posture snapshots (`[intel] posture_report_output` + `posture_poll_seconds`), writes atomic reports, and preserves alert identity across unconfirmed retries.

### Supply-chain CI & privacy documentation

- **Automated dependency advisory scanning:** Adds `.github/osv-scanner.toml` and a pinned `osv-scanner` job (`Dependency advisories`) in `.github/workflows/ci.yml` so any new unreviewed crate advisory fails CI immediately, plus `.github/dependabot.yml` for weekly Cargo and GitHub Actions updates.
- **Privacy & security policy refresh:** Adds `PRIVACY.md` documenting local-first defaults, OS disk encryption (LUKS) guidance for SQLite/backups at rest, and explicit opt-in outbound data boundaries, and updates `SECURITY.md` for `v1.3.0`.

## 1.2.0 - 2026-12-18

Feature and hardening release shipping the guided signed Linux installer toolkit directly in the repository and wiring all four `v1.1.0` telemetry modules into opt-in live daemon collectors (all off by default).

### Guided signed Linux installer (`installer/`)

- **Zero-pipe, signature-first Linux installer (`installer/install-spudguard.sh`, `installer/uninstall-spudguard.sh`, `installer/verify_release_tarball.sh`, `installer/install_payload.py`):** Verifies the OpenSSH Ed25519 signature (`spudguard-release`) on `SHA256SUMS` and exact archive SHA-256 against the pinned `installer/allowed_signers` key before reading a single archive member.
- **No-root `--demo`, `--guided`, and `--dry-run` workflows:** Launches the loopback-only sample web dashboard (`127.0.0.1:8611`) in a private temporary folder, offers an interactive guided walkthrough, previews planned files/accounts/units for `manager-gateway`, `sensor`, and `console` roles, and supports optional `--link-spudctl`, `--with-fleet-sensor`, and `--with-update-check` flags.
- **Hardened staging and credential-safe removal:** Enforces pre-allocation PAX/GNU tar member bounds and bounded gzip decompression, writes atomic install receipts with rollback on failure, never overwrites existing files, never starts services automatically, never installs `spud-execd` containment binaries, and protects `/var/lib/spudguard-shadow/model-keys`, `/etc` configs, keys, and ambiguous files even under `--purge-data`.

### Opt-in live collectors (all off by default)

- **`spud-agent` `[arp_watch]` and `[posture_export]`:** Wires live `/proc/net/arp` MAC-flip detection into the sensor supervisor with partial-capacity admission, preserved observation timestamps, bounded raw byte accounting, and cross-source spool ordering, plus atomic `0600` listener posture snapshot export from live `/proc/net/tcp*` state (with bidirectional symlink/alias refusal and private state-file overlap checks).
- **`spud-feedsd` loopback OTLP/HTTP `/v1/logs` receiver (`[otlp]`):** Adds an opt-in loopback-only OTLP JSON HTTP/1.1 receiver with strict `0600` bearer token loading, fixed-width constant-time token comparison, zeroizing non-reallocating buffers, exact byte-bounded queue accounting, `503` OTLP `Status` backpressure, secret redaction, and graceful SIGTERM drain into `otlp.jsonl`.
- **`spud-netsensord` extended sidecar (`extended_records`):** Wires TLS JA4 / TLS 1.2 certificate-flag extraction, QUIC Initial parsing, and passive L2 anomaly detection (ARP spoofing, rogue DHCP, rogue IPv6 RA) into an opt-in sidecar JSONL output with bounded draining, bidirectional symlink containment, and graceful degradation when the extended sink fails.
- **`spud-ingest` ARP & OTLP normalization:** Normalizes live `spud-arp-watch` and `spud-otlp` envelopes cleanly into the manager intake pipeline.

## 1.1.0 - 2026-12-17

Minor feature and hardening release adding signed self-update with opt-in auto-update, browser WebAuthn passkey Admin Mode unlock with inline SVG QR pairing, multi-host network sensor correlation and flow/wire anomaly detection, shell AST and AI-agent harness inspection tools, portable offline case bundles, expanded 14-binary release bundles, and quarantine/storage/mobile-console hardening.

### Signed self-update and opt-in auto-update

- **Signed self-update CLI (`spudctl update`):** Adds `check`, `verify`, `download`, `apply` (`--plan` dry-run by default; `--apply` atomic swap), `status`, and `render-units`. Verifies GitHub Release tags, checks `SHA256SUMS.sig` in-process with Ed25519 `SSHSIG` against the pinned `spudguard-release` key, verifies tarball and per-binary `RELEASE_MANIFEST-*.json` SHA-256 digests, extracts POSIX USTAR archives in pure Rust, runs `spudd rehearse-upgrade`, refuses downgrades and cross-destination/symlink swaps, binds pre-swap backup digests, and rolls back automatically on swap or post-restart health-check failure while keeping clean rollbacks distinct from incomplete recoveries.
- **Opt-in auto-update and `/updates` console page:** Auto-update stays **Off (manual updates only)** by default, with hardened `0700` status directory permissions and cross-user lock ownership checks. `spud-console` adds a read-only `/updates` status page showing installed vs latest release, auto-update policy state, update history, and operator CLI guidance.
- **Expanded 14-binary release bundles:** Release tarballs now bundle `spud-network-summary`, `spud-rootwatch`, `spud-dns-fetch`, and `sg-notify` alongside the core manager, gateway, console, sensor, flow, netsensor, feeds, CLI, and `spud-execd` programs.

### Passkeys, hardware-key guards and zero-JS QR pairing

- **Browser WebAuthn ES256 Admin Mode unlock (`spud-console`, `spudd`):** Adds `admin_passkeys_file`, an isolated `/settings/passkey` ceremony page, canonical 32-byte base64url challenge round-trip verification, monotonic `signCount` rollback protection, and `spudd console-admin-init --passkey-challenge` / `--passkey-register-file` CLI pinning.
- **Live-quarantine hardware-key guard:** Opt-in `require_hardware_key_for_live_quarantine = true` requires a WebAuthn passkey or touched `sk-` hardware SSH key before switching quarantine to Live mode, editing the host allowlist, or releasing a quarantine.
- **Inline zero-JS SVG QR codes:** Renders offline SVG QR codes directly in the console for **Settings → Pair another phone (QR)** (sign-in URL only) and **Machines → Sensor gateway QR** (non-secret setup metadata), with no external scripts or third-party assets.

### Network visibility, detection and response planning

- **VLAN capture and offline IP intelligence (`spud-sys`, `spud-netsensor`, `spudd`):** Hardens Linux `AF_PACKET` VLAN/QinQ capture with `PACKET_AUXDATA` and `SO_TIMESTAMPNS` so hardware-stripped 802.1Q frames are preserved instead of dropped, wires bidirectional IPv4/IPv6 `IpIndex` offline threat-list matching into live/shadow intake, and preserves multi-list intelligence keys cleanly.
- **Multi-host network sensors and cross-source chains (`spudd`, `spud-flow`, `spud-console`):** Adds `[[feeds.netsensors]]` multi-host health and per-sensor counters (`net_agent_counters`), distinct per-sensor `/source` headings, top-of-Brief `network_sensor` gap warnings, opt-in wire anomaly alerts and unannounced gateway/DNS drift promotion, `FlowSite` hardening, `spud-flow` DoH/DoT/rogue-DNS and C2 beaconing detectors, and cross-source `net_conn`/flow intrusion chain admission in the live shadow manager.
- **Shell pipeline AST and firewall log parsers (`spud-detect`, `spud-feeds`):** Adds a bounded POSIX shell pipeline AST analyzer (`spud-detect::shell_ast`) for obfuscated pipelines and reverse-shell patterns, multi-vendor firewall log parsers (`spud-feeds::firewall_log` for OPNsense/pfSense `filterlog`, MikroTik, and Linux `nftables`/`iptables`), and coded rule names across console views.
- **Timed gateway blocks and DNS RPZ planners (`spud-response`):** Adds fail-closed timed external IP blocklist planning (`gateway_block`, protecting RFC 1918/ULA ranges with `nft` `auto-merge`) and DNS RPZ / `dnsmasq` sinkhole generation (`rpz`) with subdomain bounds.

### Operator investigation, rule testing and AI-agent harness tools

- **Portable offline case bundles (`spudctl case-bundle build|verify`):** Builds and verifies read-only, SHA-256-checked POSIX USTAR forensic bundles from manager state and up to 4,096 Black Box segments with anchor reservation and secret redaction.
- **Rule dry-run and AI-agent harness tools (`spudctl rules-test`, `spudctl agent-hook eval|scan`, `spud-agent::agent_harness`):** Adds read-only fixture replay for scenario and custom rule packs plus an AI-agent harness pre-action evaluator and NDJSON transcript scanner (monitor-only by default, opt-in `--enforce` blocking, cross-step sequence detection).

### Quarantine safety, storage reliability and console polish

- **Quarantine state and driver hardening (`spudd`, `spud-execd`):** Tracks pre-confirmation `LeaseState::Quarantined` reconciliation (`pending_reconciliation`), uses conditional atomic transitions (`Repairing -> AwaitingRelease`) on repair timeouts, hardens OpenWrt SSH timed `nftables`, alias, UniFi, and escape-hatch safety checks, and surfaces active lease badges and provider capabilities on **Machines**.
- **Storage, folding and mobile UX (`spud-store`, `spud-ingest`, `spudd`, `spud-console`):** Hardens SQLite WAL close/`-shm` tracking, surfaces exact `rehearse` failure causes, adds read-only sudo diagnostic folding, resumes archived phone-review migration (`v2`), aligns all-off Settings defaults, and improves mobile layout readability.

### Library-only additions (unit-tested, not yet wired as live collectors)

- **`spud-netsensor`:** Privacy-safe TLS JA4 and TLS 1.2 certificate-flag extraction, QUIC Initial packet parser (`quic`), and passive L2 anomaly detector (`l2_anomaly` for ARP spoofing, rogue DHCP, and rogue IPv6 RA).
- **`spud-agent`:** `/proc/net/arp` MAC-flip monitor (`arp_watch`) with bounded 1,024-flip retry queue and preserved observation timestamps.
- **`spud-feeds`:** Loopback-only, secret-redacting OTLP/HTTP JSON log parser (`otlp`).
- **Posture listener export:** `net_conn` → `posture_pack` listener export helpers.

## 1.0.2 - 2026-12-15

Maintenance and hardening release adding the first-class forced-command SSH repair-door helper, Linux `nftables` quarantine kernel hardening, offline operator evidence producers, feed noise reductions and read-only console operator guides.

### Quarantine, SSH repair door and kernel hardening

- **First-class SSH repair-door helper (`spudd repair-door`):** Ships a zero-shell forced-command SSH helper for managed Linux hosts and gateways supporting `probe` (`spudguard-network-host probe`), confined Line 3 inspection and exact-undo repair (`line3`, fenced away from the owner-only `0700` vault and `nft` binary), and opt-in `--allow-nft` isolation that re-generates canonical `nft -f -` scripts server-side, refuses script mismatches, and confirms state empirically via `nft list set`.
- **Bidirectional Linux `nftables` escape hatch (`spud-execd`):** Fixed `HostLocal` (`input`/`output`) and `GatewayForward` (`forward`) chain generation so both outbound sensor uplink and new inbound manager SSH/repair-door and `nft release` connections stay open before drops while all other peers and unlisted ports remain blocked.
- **Lazy `nf_conntrack` survival on Linux `>= 5.1`:** Added stateless non-SYN `ACK` reply rules (`tcp sport { ports } tcp flags & (syn|ack) == ack accept`) so pre-existing SSH and sensor sessions survive mid-stream `nf_conntrack` hook attachment (`nf_ct_netns_get`) on hosts without prior `ct` rules while still blocking any new `SYN` to unlisted ports.
- **RFC 4861 IPv6 Neighbor Discovery under `HostLocal`:** Keeps on-link IPv6 `NS`/`NA`/`RA` inbound and kernel-only `NS`/`NA` outbound (`ip6 hoplimit 255`, `icmpv6 code 0`) open after dropping userspace-socket traffic (`meta skuid 0-4294967294`) sourced from `@quarantined_v6`, preserving neighbor unreachability detection without permitting raw-socket ICMPv6 exfiltration or rogue Router Advertisements.

### Operator tooling, feeds and console

- **Offline `spudctl` producers:** Added `spudctl backup-evidence-record`, `spudctl posture-eval`, and `spudctl intel-bundle` with fail-closed validation and honest trust-domain/custody recording.
- **Signal-to-noise alignment:** Moved UniFi `400`–`403` client connect/roam/disconnect lifecycle traffic to `retention_only` across `spud-feeds` and `spud-ingest` while preserving device context, and handled SSH `5762` (connection reset) and `5745` (disconnected tunnel) cleanly in `spudd`'s review gatherer.
- **Read-only console operator guides (`spud-console`):** Added collapsible, zero-script operator setup folds for forced-command `spudd repair-door` (`#repair-door-setup`) in Quarantine settings and real `spudd`/`spudctl` backup verification and posture refresh commands (`#backup-evidence-commands`) on `/backups/posture`.

## 1.0.1 - 2026-12-14

Maintenance release adding full OAuth model sign-in across providers and fixing live log-rotation and file-lock reliability.

### AI and model sign-in

- **ChatGPT / OpenAI Account sign-in:** Ships OpenAI's official verified PKCE endpoints, RFC 8707 resource indicator (`https://api.openai.com/v1`), and subscription-usage scopes built in. The OpenAI API-key drawer links directly to ChatGPT / OpenAI Account for subscription sign-in.
- **Built-in official OAuth/OIDC defaults:** Adds verified official endpoints for Vercel AI Gateway (Device and PKCE), Hugging Face (PKCE and Device), OrcaRouter (PKCE), and Google Gemini (PKCE and Device), alongside built-in OpenRouter and GitHub Models.
- **In-console OAuth app saving:** Provider Studio now includes an interactive **Save OAuth app** form (`POST /models/studio/save-app`) for presets and **Custom OAuth / OIDC** providers. Only public client IDs are accepted (no client secret is ever requested or stored), saved owner-only (`0600`) in `model_keys_dir/oauth-apps.toml` and active immediately with no restart.
- **Browser PKCE everywhere:** Accepts standard benign OIDC callback metadata (`iss`, `scope`, `client_id`, `session_state`, `authuser`, `prompt`, `hd`), adds a CSRF-safe console return route (`GET /models/studio/callback` to 1-click POST confirmation), and enables PKCE paste mode on both Provider Studio and the main OAuth card.
- **Signed-in accounts on Lines 1, 2, and 3:** Signed-in OAuth accounts can be selected directly in **Use a signed-in account** on Line 1, Line 2, and Line 3 with automatic token refresh. OAuth-backed models remain strictly advice-only (`execution_authority = "none"`) and never act or close cases.

### Sensor and store reliability

- **`spud-store` host-resource file lock:** Explicitly unlocks the `flock` handle on drop so multi-threaded child spawns cannot keep a released lock held across `exec`.
- **`spud-agent` live rotation follower:** Hardened `find_previous` against a concurrent rotation race during directory scans so intermediate numbered rotated files are verified atomically and never silently skipped, and fixed ext4 inode-reuse tracking in the live rotation test suite.

## 1.0.0 - 2026-12-13

This entry describes the source for the first release. Check the [release gates](docs/ROADMAP-TO-RELEASE.md) before relying on an integration or installing binaries.

### Collection and evidence

- Linux sensors follow selected journal, audit, file and log sources. A durable spool tracks delivery and gaps. The gateway authenticates enrolled sensors over pinned mutual TLS 1.3.
- The manager normalizes events, correlates findings and keeps cases in SQLite. Network inputs include IPFIX and NetFlow v9. One can generate daily summaries without asking a model.
- The optional black box stores compressed segments locally. Retain-until-clear is the default full-box policy. Overwrite is opt-in. Both storage pressure and incomplete coverage matter when interpreting a case.
- `spudd blackbox-storage` displays the newest reported capacity, fill, state and audit result. `spudd blackbox-audit` requests a bounded sample from one named or randomly selected eligible sensor. Reconciliation checks checkpoints and scans returned records for typed findings and threat indicators.
- Network telemetry on every path. `spud-agent` decodes Linux audit `SOCKADDR` records (IPv4, IPv6 and Unix destinations with the owning PID, executable and system call) and adds TCP state, inode, send and receive queues and bounded process attribution to `/proc/net` socket records; `record_baseline_and_closing` is opt-in. `spud-flow` alerts carry the full 5-tuple, packets, bytes, direction, TCP flags and interfaces, and city, region and country names when a local database has them. The network sensor's full records (ports, protocol, direction, bytes and packets, duration, state, DNS, TLS and HTTP) are unpacked into per-peer summaries, and `spud-ingest` keeps every socket, process and `SOCKADDR` field.
- Offline IP intelligence (`spud-proto::ip_intel`), with no lookup ever sent: IP scope (LAN and RFC 1918, Tailscale and CGNAT, loopback, site inside, public), IANA IPv4 `/8` and IPv6 regional registry, and 107 port, service and risk labels work out of the box. Optional local MaxMind or DB-IP `.mmdb` files (City or Country, and ASN) in `[geoip] dir` (site) or `geoip_dir` (console) add country, region, city and AS. They are read once, read-only and size-bounded, and links are refused.
- Quiet-day spot audits are opt-in and off by default. The manager's tick uses a UTC threshold and a once-per-day guard, and requests an audit only after positive attack-check coverage. Console storage meters, the random-pull button and the brief receipt still need integration verification.

### Console and operator workflow

- Server-rendered pages for the brief, machines, network, cases, models, playbooks, backups and settings. SVG charts and text summaries require no JavaScript.
- Labeled device sessions, one-use tickets, sign-out controls and a read-only approval helper. The ticket QR contains just the sign-in address. Treat an **authenticator enrollment QR** as a secret.
- Optional Admin Mode unlock with a salted PBKDF2-HMAC-SHA256 verifier (600,000 rounds), six-digit TOTP with replay protection or an SSH challenge, including supported FIDO2-backed keys. It stays on until locked, sign-out, device revocation or the session's end, up to 14 days.
- A device sign-in lasts 14 days on the loopback address and on a private host name alike, and for all of it the device may answer cases, change settings and use Admin Mode.
- **Needs you** (`/needs-you`) takes 1-tap rulings: **Safe / Routine**, **Needs a look** or **Suspicious**. The opt-in **Ask Line 3 (Auto-decide)** (`allow_line3_auto_decide`) asks Line 3 about one case at a time, up to 240 an hour, and shows **Line 3 decided & why**. The ruling is recorded as advice, never acted on.
- A case page's **Network & connection evidence** fold lists connected addresses with offline location, AS and scope, ports and services, direction, bytes and packets, state and the owning process (from Linux audit records, and from `/proc` only for processes the sensor's account may read under its hardened systemd unit), links each address to `/traffic?ip=…` and fences untrusted machine text. **Needs you** shows a compact network and process line, `/traffic` tags ports and scopes, and **Settings → Inputs** shows the offline GeoIP status read-only.
- Calls per hour are editable after an admin unlock on **AI & Models** and **Settings**: up to 3,600 an hour for each model line and up to 600 an hour for an external Line 3 advisor.
- **Prepare a case for sharing** (`allow_case_export` with the site's `allow_console_exports_and_verify`): a scrubbed `spudguard.community-case.v1` preview of one case, downloaded as `.json` or `.md` bound to the reviewed `bundle_sha256`. Addresses, MACs, host and user names, home paths (quoted or not, spaces included), private domains, credentials, exact times and raw case IDs are removed, and a survivor refuses the bundle. Nothing is uploaded.
- **Community batch share** on the case list (same two switches): 1 to 5,000 cases (500 by default), newest first from the hot queue and then the archive, as one `spudguard.community-case-batch.v1` `.jsonl` file of at most 16 MiB. One random salt per batch keeps `host-` pseudonyms consistent inside it and unlinkable across batches. Each case, each line and the whole file are checked; a case that leaks or shows another case's names is left out and counted. A session-bound preview is downloaded exactly as reviewed within 15 minutes. Nothing is uploaded.
- Manager-validated requests for model tests, model selection, pause and layer settings. Time-limited Away and Maintenance announcements, routine drafts for review and an enrollment sheet for a new sensor. A draft never changes policy by itself.
- UTC quiet hours defer routine notifications. Critical and urgent system alerts pass through. Test notification, sanitized JSON and HTML case export, backup confidence and read-only verification use individually configured console bridges.
- **Black & Ivory** is the console's only look: three finishes (Obsidian Rail + Ivory, Obsidian & Ivory Dark, Warm Ivory Studio) and three accents (Cobalt, Harvest Gold, Pure Ink), chosen during `/setup` or at `/settings?tab=theme`, with no script, and Live or Paused motion. The earlier looks and their top-navigation shell are removed, and a display choice saved by an older console is read into the nearest Black & Ivory finish and accent.
- **Machines** shows each sensor's own reported memory and processor use beside its planned RAM, CPU and Black Box budget.
- The expanded provider picker, local-time controls, pending draft list and first-run checklist remain previews or integration work.

### Model review and playbooks

- Optional deterministic guard before the first model. Line 2 reviews evidence with citations. A separate reviewer may assess a proposed action. A model never receives execution authority.
- Thirty-eight provider profiles distinguish local endpoints, API keys, accounts and enterprise credentials. Seven profiles describe account sign-in. Clean-room OAuth implements RFC 8628 device authorization and RFC 7636 PKCE, including redirect and paste-code support in the library. The live bridge currently offers device authorization only.
- Provider-specific verification, device destination checks, bounded model discovery with a five-minute cache, reasoning-effort limits and Vercel team lookup. No embedded third-party client secrets.
- Line 3 external agent configuration, signed probe and advisory webhook contract. A probe does not establish automatic case delivery: a case packet is sent only when an operator asks Line 3 about that case. An external reply cannot satisfy a required second vote.
- Lines 1 and 2 are shown a case's network peers (address, scope, region, country, AS, direction, transport, ports with service and risk, counts, bytes, packets, duration, TCP states and owning process), flow alerts, `spud-net-watch` sockets and audit destinations. Line 3 (`spudguard.escalation.v1`) gets up to 2,400 characters per summary with the event, the review document, the sensor's evidence, nearby network records, playbook facts and the Line 1 and Line 2 readings. Only secrets are masked for the review lines; addresses, MACs, host names, user names and paths are scrubbed only on export and sharing. An external Line 3 advisor may be allowed 1 to 600 calls an hour.
- Sixteen compiled scenarios. Preview TOML or JSON packs up to 64 KiB, inspect the diff and export a sanitized version. Custom rules can tighten the compiled floor. Added scenarios are advisory. The manager’s compiled evaluation is shadow only. Applying saved custom limits to this path remains unverified.
- Verdict v2 records a rule assessment and proposed class when requested. Both decision-use switches remain unavailable.

### Network host quarantine

- Opt-in with the console's `allow_quarantine_actions`; every change needs a live Admin Mode unlock. With it off (the default), and in **Trial** or **Learning**, SpudGuard is advisory and changes no host. A fresh site is in **Trial** (never acts) with an **empty per-host allowlist**. **Learning** records dry-run "would act" decisions only. In **Live**, a Line 2 `suspicious` reading on a high or critical case for an allowlisted, unprotected host can open a lease-bounded quarantine automatically. Line 3 inspects or repairs a quarantined host only on the operator's explicit press.
- Protected infrastructure from the site file (SpudGuard's own machines, gateways, name servers, owner addresses, time sources, network host endpoints, the manager's guest) is checked before and after the allowlist. No live quarantine opens while the manager's address is unknown.
- One **Emergency stop** (**Stop actions and request release**) stops every playbook and asks every network host to release; it cannot be turned off while a release is unconfirmed.
- Eight network host providers with **Test connection**: UniFi, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, Linux `nftables` and a signed HMAC webhook. A quarantine or release counts only when the provider affirmatively confirms it. Proxmox VE state is journaled before any change and restored on release. MikroTik and local `nftables` also end the quarantine themselves at lease end.
- Four built-in action playbooks: `quarantine_and_line3_inspect`, `persistence_quarantine_and_repair`, `lateral_movement_quarantine` and `forensic_capture_only`. Line 3 proposes confined, bounded tool calls inside the lease; repairs write an exact-undo snapshot first and run only through a repair door named in the site's `quarantine-site.json`, never a raw shell.
- Drivers are tested against the providers' documented interfaces. Prove your own router, firewall or hypervisor in Learning before Live.

### Recovery and operations

- Manager snapshots, read-only checks and restore drills. Keep an independent gateway backup. Rehearse recovery of the matched pair before upgrading.
- Offline checks for readiness, recovery, canaries, backup posture, restoration and case custody. Optional report refresh timers cover posture, custody and notification backlog.
- Resource plans: the manager and gateway size their Tokio runtime and SQLite cache from a saved plan at startup (`lightweight` by default). `spudctl resources` previews every change until `--apply`. The console editor is off by default. No tool changes a service limit.
- Separate privileged tools remain disabled. Offline Stage A4 helpers for `collect_evidence` and `exact_undo_fix` are library code behind a verified lease or Q2 hold and a fresh owner hardware approval. No shipped program runs them.
- Release targets are Linux x86_64 and aarch64. Verify the signed checksum for the exact bundle before use.

### Limits

- No independent security audit.
- The separate privileged `spud-execd` containment is not qualified on production hardware and stays off. Stage A3 requires physical FIDO2 approvals. Stage A4 requires isolated drills and demonstrated rollback.
- `exact_undo_fix` and `collect_evidence` are held: no shipped program runs them, and they stay unqualified until Stage A4 drills pass. Phone passkeys are a preview only.
- No native Windows or macOS sensor. Windows and macOS PCs can use the browser console and are visible to network summaries. See [Upcoming updates](docs/UPCOMING-UPDATES.md).
- Posture pack settings exist, but the manager does not read them yet. Delivery to a notification service cannot prove handset receipt.
- The sensor target is 32,000,000 bytes combined RSS including helpers and half a CPU core on average, with a 40,000,000-byte working ceiling only for a measured Black Box need. Measure locally. No fleet-wide fit is claimed.
- [Third-party licence texts](THIRD-PARTY-LICENSES.txt) are collected from the locked crate archives. All 331 of 331 crates resolve to verbatim notices (0 unresolved entries). Ten crates whose crates.io archives omit a standalone licence file were resolved from their exact packaged upstream VCS revisions.
