# Upcoming updates

What is still needed after SpudGuard `v1.4.0`. The README keeps a short summary under
[Still needed (after v1.4.0)](../README.md#still-needed-after-v140).

[Documentation index](INDEX.md) · [System state](SYSTEM-STATE.md) · [Roadmap](ROADMAP-TO-RELEASE.md) · [Windows access and coverage](WINDOWS-ACCESS-AND-COVERAGE.md)

This page separates what SpudGuard `v1.4.0` ships today from remaining qualification and planned work. Every planned item still needs testing, review and release approval, and scope or timing can change.

## What v1.4.0 covers

- **Flow-confirmed inbound escalation, settle delay & escalation cards (`spudd`, `spud-flow`, `spud-feeds`, `spud-intel`).** Adds `[feeds.flow_summary]` (`path` + `settle_seconds`) with `2750`/`0640` `SharedOutputDir` custody in `spud-flowd`, escalates listed inbound probes drawing host replies into `manager_playbook_escalations` (`high`/`critical` offline Threat Alert Summary cards), injects flow reply counts into Line 2 `network_context`, extracts class-200 UniFi IPS enforcement/zone context, and ships the dry-run-by-default `spudd::unifi_block` Local API adapter.
- **Clean-room defense algorithm libraries.** Adds `spud-flow::regime_shift` (two-sided Page–Hinkley/CUSUM + surprise-momentum), `spud-store::atomic_redo` (`AdHash256` + signal-fenced `.pending-redo` publisher), `spud-ai::audit_sample` (`BernoulliAuditMonitor`), and `spud-response::composition_gate` (static capability lattice and transitive taint-flow blocker).

- **Linux fileless & persistence defense (opt-in, off by default).** Adds `#![forbid(unsafe_code)]` `[proc_watch]` (`memfd:` fileless execution, `(deleted)` executables, `/dev/shm`/`/tmp`/`/var/tmp` exec, `/etc/ld.so.preload`, new/reloaded `/proc/modules`) and `[persistence_watch]` (curated systemd units/generators, cron, sudoers, PAM, sshd config, `/etc/profile.d`, `/etc/rc.local`, and explicit `authorized_keys_paths` SHA-256 baseline diff with zero content exfiltration) on `spud-agent`, wired end-to-end into `spud-ingest` and 7 `spudd` rules.
- **Last-mile manager & feed wiring (opt-in, off by default).** Wires firewall logs in `spud-feedsd`, shell AST evidence (`[detection] enable_shell_ast`), `spud-netsensord` extended sidecar alerts (`extended_path` + `enable_extended_alerts`), loopback OTLP telemetry tailing (`[feeds.otlp]`), and live posture polling (`[intel] posture_report_output` + `posture_poll_seconds`) into `spudd`.
- **Automated supply-chain scanning & privacy policy.** Adds pinned `osv-scanner` CI dependency advisory checks (`.github/osv-scanner.toml`), weekly Dependabot updates (`.github/dependabot.yml`), and a dedicated [privacy policy](../PRIVACY.md).
- **Guided signed Linux installer and 14-binary signed bundles.** Ships [`installer/`](../installer/README.md) (`--demo`, `--guided`, `--dry-run`, `--verify-only`, receipt-checked credential-safe uninstall) alongside native 64-bit Linux (`x86_64` and `aarch64`) manager, gateway, console, sensor, flow, netsensor, feeds, CLI, and `spud-execd` programs, with signed self-update (`spudctl update`) and default-off opt-in auto-update (`/updates`).
- **Passkey Admin Mode, OAuth sign-in and inline QR pairing.** Browser WebAuthn ES256 Admin Mode unlock (`/settings/passkey`), opt-in live-quarantine hardware-key guard (`require_hardware_key_for_live_quarantine = true`), OAuth PKCE/Device sign-in across built-in and custom OIDC providers, and zero-JS SVG QR codes for phone pairing and sensor gateway setup.
- **Hardened quarantine, network visibility and operator CLIs.** Forced-command `spudd repair-door`, Linux `nftables` hardening, VLAN/QinQ `PACKET_AUXDATA` capture, multi-host `[[feeds.netsensors]]`, bidirectional offline `IpIndex`, DoH/DoT & C2 beaconing detectors, cross-source `net_conn`/flow chains, shell AST & AI-agent harness tools (`spudctl agent-hook`), and offline `spudctl case-bundle` and `spudctl rules-test`.
- **Windows and macOS PCs through the browser and network.** A Windows 10/11 PC or Mac can open the private console over SSH or a private VPN ([Windows access and coverage](WINDOWS-ACCESS-AND-COVERAGE.md)), and router flows/DNS summaries show their network traffic. Keep your existing endpoint protection on those machines until native sensors ship.

## Still needed (after v1.4.0)

| Area | Still needed |
| --- | --- |
| **Live qualification, soak receipts & real-device proof** | Clean-machine install and 7-day sensor soak receipts within the 32 MB / 0.5-core budget (including privileged `CAP_NET_RAW` capture RSS/CPU measurement of `spud-netsensord` extended sidecar and real-host qualification for `[proc_watch]` + `[persistence_watch]`); live clean-machine `spudctl update` and automatic-rollback drill; live phone-camera QR pairing and physical USB/NFC YubiKey WebAuthn checks; real-hardware proof of all eight quarantine providers (UniFi, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, Linux `nftables`, signed webhook) plus a failed-release drill |
| **Richer action playbooks & pending console integrations** | Action playbooks for the scenarios that have only shadow playbooks today (data exfiltration, command-and-control contact, a rogue device, backup tampering); owner-authored action playbooks; an owner **Quarantine now** button; and wiring the brief receipt, full provider picker, pending draft viewer, local-time console controls, and handset receipt probes |
| **Full passkey sign-in & Stage A3/A4 containment** | Browser passkey device sign-in (beyond Admin Mode unlock), short-code sensor enrollment, YubiKey recovery and ceremony helpers, **Stage A3** physical FIDO2 approvals, and **Stage A4** isolated disposable-machine drills for `spud-execd` (`collect_evidence` and `exact_undo_fix` stay held as library code) |
| **Distribution packages & gateway backups** | Native `.deb` / `.rpm` distribution packages; bundling the `sg-table-load` helper script alongside the 14 ELF binaries; and adding the gateway store to daily backups |
| **Native Windows & macOS sensors** | `spud-win-agent` and `spud-macos-agent` (see below), each with its own measured resource fit, installer and qualification |
| **Line 4 — dedicated large cyber model escalation** | A fourth escalation tier backed by a large cybersecurity specialist model — planned via the [Blackfrost AI](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) — for high-stakes cases that warrant deep specialist review; model selection, privacy boundaries and contract are still being worked out |
| **Independent third-party security audit** | External security review and follow-up verification (project self-reviews and AI-assisted reviews do not establish third-party assurance) |

> **Want something added or improved?** Open a pull request (or an issue) for any playbook, network-host driver, sensor collector, QR/hardware-key workflow, or fix you want to see — we'll review it and see what we can do! See [Contributing](../CONTRIBUTING.md).

## Native sensors for other systems

| Planned sensor | Target | What it would add |
| --- | --- | --- |
| `spud-win-agent`, a native Windows sensor | Proposed for a future release | Windows process, service, scheduled task, account and file events, through the same enrollment and gateway as a Linux sensor |
| `spud-macos-agent`, a native macOS sensor | Proposed for a future release | macOS process, launch item, account and file events, through the same enrollment and gateway |

Neither sensor is included in 1.0.0, and no release date is set. Their program names follow the Linux sensor binary, `spud-agent`. Each would need its own measured resource fit against the sensor budget below, its own installer and its own qualification before release.

## Companion tools

These would be separate, optional programs in Rust with no runtime dependencies beyond the standard library and the existing workspace crates. None would gain authority to change a machine.

| Tool | Purpose |
| --- | --- |
| Prometheus exporter | Read-only metrics from manager and gateway health for an existing monitoring stack |
| Terminal console (TUI) | The daily brief, machines and cases in a terminal, read-only |
| MCP server | Read-only case and health lookups for an assistant you run yourself, with the same advisory limits as the model review |
| Offline forensic verifier | Check a copied evidence store, Black Box segment or backup snapshot on another machine without the manager |
| Configuration linter | Check site, console, sensor and resource-plan files before a restart |
| Syslog bridge | Forward selected case summaries to an existing syslog receiver |
| Threat packs | Signed, versioned bundles of local threat lists and detection settings |
| FIDO2 ceremony helper | Guide enrollment and recovery of the hardware keys used for Stage A3 approval |

## Integrations

- **FXBot plugin.** A separate, standalone read-only and advisory SpudGuard plugin for FXBot ([`ThePotatoLordsLaboratory/fxbot-plugin-spudguard`](https://github.com/ThePotatoLordsLaboratory/fxbot-plugin-spudguard)) is now listed in FXBot `0.16.0+` under **Plugins → Browse → Listed**. It can show case summaries and answer questions, and cannot approve, contain or change anything. It remains separate from SpudGuard core.

## Safety work still ahead

- **Phone approvals.** The phone passkey preview cannot authorize an action. A WebAuthn approval flow still needs enrollment, recovery and replay checks. Console sign-in and admin unlock grant no `spud-execd` containment approval. Admin Mode does gate the opt-in network host quarantine settings: in **Live** mode, a Line 2 `suspicious` reading on a high or critical case can quarantine an allowlisted host automatically, so a physical key touch for those changes is on the list above.
- **Response and recovery.** Stage A3 still requires a physical security-key check. Stage A4 still requires isolated, disposable-machine drills and verified recovery. The offline `collect_evidence` and `exact_undo_fix` helpers stay library code, behind a verified lease or Q2 hold and a fresh owner hardware approval, until that qualification is done, and they never act on their own. The separate privileged `spud-execd` crate stays off and unqualified.
- **Independent review.** An external security audit and follow-up verification are planned. Project reviews do not establish third-party assurance.

## Sensor resource budget

Every sensor, on any system, is held to the same design targets: **0.5 CPU core** on average and **32,000,000 bytes** of combined resident memory, including collection helpers. A sensor may go up to a **40,000,000-byte** working ceiling only when its Black Box recording or read-out needs it, and every case over the target carries a measured reason. The Black Box itself is sized per sensor from 1 to 10,240 MiB. See [Hardware and sizing](runbooks/HARDWARE-AND-SIZING.md#measure-the-sensor-and-its-helpers-together).
