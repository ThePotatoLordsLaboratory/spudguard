# Upcoming updates

The things still needed after SpudGuard 1.0.0. The README keeps a short version under
[Things still needed](../README.md#things-still-needed-post-v100-roadmap).

[Documentation index](INDEX.md) · [System state](SYSTEM-STATE.md) · [Roadmap](ROADMAP-TO-RELEASE.md) · [Windows access and coverage](WINDOWS-ACCESS-AND-COVERAGE.md)

This page separates what SpudGuard 1.0.0 does today from planned work. The first section summarizes v1.0.0. Subsequent sections describe proposed additions whose scope and timing may change. Every item still needs testing, review and release approval, and a target milestone can move.

## What 1.0.0 covers

- **Linux endpoints.** Native sensors, the gateway, the manager and the console run on 64-bit Linux, `x86_64` and `aarch64`.
- **Windows and macOS PCs through the browser.** A Windows 10 or 11 PC, or a Mac, can open the private console over SSH or a private VPN. See [Windows access and coverage](WINDOWS-ACCESS-AND-COVERAGE.md).
- **Windows and macOS PCs through the network.** Router flow records and optional DNS summaries can show the traffic of any PC on a monitored path. They cannot show its processes, files or local logins. Keep your existing endpoint protection on those machines.

## Things still needed (post-v1.0.0 roadmap)

| Area | Still needed |
| --- | --- |
| **Richer action playbooks and real-device quarantine qualification** | Action playbooks for the scenarios that have only shadow playbooks today (data exfiltration, command-and-control contact, a rogue device, backup tampering); owner-authored action playbooks; an owner **Quarantine now** button; a failed-release drill; and proof of all eight network host drivers on real routers, firewalls, switches and hypervisors. Today they are tested against the providers' documented interfaces only |
| **QR code onboarding and mobile pairing** | Inline zero-JS SVG QR codes in the console are implemented and unit-tested (**Settings → Pair another phone (QR)** for the sign-in URL only, and **Machines → Sensor gateway QR** for non-secret sensor setup metadata); still needs live phone-camera pairing qualification and short-code enrollment helpers |
| **Hardware security keys and passkeys (FIDO2, WebAuthn, YubiKey)** | Browser WebAuthn ES256 Admin Mode unlock (`admin_passkeys_file`, isolated `/settings/passkey` ceremony page, monotonic `signCount` rollback check, `spudd console-admin-init --passkey-challenge` / `--passkey-register-file` CLI pinning) and the opt-in `require_hardware_key_for_live_quarantine = true` guard (requiring WebAuthn or a touched `sk-` hardware SSH key before Live mode, allowlist edits or quarantine release) are implemented and unit-tested; still needs Stage A3 qualification with physical YubiKeys over USB and NFC, browser sign-in passkeys, and recovery drills |
| **Signed self-update and opt-in auto-update** | Implemented and unit-tested (`spudctl update check|verify|download|apply|status|render-units`, in-process Ed25519 `SSHSIG` verification against the pinned release key, pure-Rust USTAR extraction, `spudd rehearse-upgrade`, atomic swap with automatic rollback, opt-in default-off systemd timers, and the read-only `/updates` console status page); still needs live clean-machine and rollback drill qualification |
| **Network security hardening (VLAN capture, offline IP intel, DoH/C2/L2/JA4/QUIC & firewall logs)** | Implemented and unit-tested across the workspace: VLAN/QinQ AF_PACKET BPF + `PACKET_AUXDATA` + `SO_TIMESTAMPNS` capture, dual-direction IPv4/IPv6 offline IP threat-list matching wired into live/shadow intake, OpenWrt SSH timed `nftables` + alias/UniFi/escape-hatch safety guards, multi-host `[[feeds.netsensors]]` + opt-in wire anomaly alerts, `net_conn`/flow cross-source chain correlation and opt-in unannounced gateway/DNS drift promotion, `spud-flow` DoH/DoT/rogue-DNS and C2 beaconing detectors, gateway timed external IP blocklist and DNS RPZ/dnsmasq sinkhole planners, passive L2 anomaly (ARP spoof, rogue DHCP, rogue IPv6 RA) and `/proc/net/arp` MAC-flip monitors, privacy-safe TLS JA4 / TLS 1.2 cert-flag and QUIC Initial parsers, multi-vendor firewall log parsers (OPNsense/pfSense `filterlog`, MikroTik, Linux `nftables`/`iptables`), and automated `net_conn` → `posture_pack` listener export; still needs real-hardware VLAN/L2 capture, router-driver, and live-soak qualification |
| **AI agent harness guard, shell pipeline AST, OTLP receiver & portable case bundles** | Implemented and unit-tested in pure Rust with zero new external dependencies: bounded POSIX shell pipeline AST inspector (`spud-detect::shell_ast`), AI agent harness pre-action hook evaluator and retroactive NDJSON transcript scanner (`spud-agent::agent_harness`, monitor-only by default with opt-in `--enforce` block and cross-step sequence detection), loopback-only secret-redacting OTLP/HTTP JSON log parser (`spud-feeds::otlp`), portable SHA-256-verified POSIX USTAR case bundle archive CLI (`spudctl case-bundle build\|verify`), and read-only fixture dry-run tester (`spudctl rules-test` + `spudctl agent-hook eval\|scan`); still needs live agent-harness integration and operator workflow qualification |
| **Model review setup, packaging and native sensors** | A guided model-review setup and provider picker; a signed installer toolkit and distribution packages; bundling the `sg-table-load` helper script alongside the ELF binaries (`spud-network-summary`, `spud-rootwatch`, `spud-dns-fetch` and `sg-notify` are bundled in the signed release tarballs from v1.1.0); clean-machine install and 7-day sensor soak receipts; the native sensors below; the brief receipt, draft viewer and local-time console controls; the gateway store in the daily backups; and an independent third-party security audit |
| **Line 4 — dedicated large cyber model escalation** | A fourth escalation tier backed by a large cybersecurity specialist model — planned via the [Blackfrost AI](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) — for high-stakes cases that warrant deep specialist review; model selection, privacy boundaries and contract are still being worked out |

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
