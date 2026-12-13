# SpudGuard documentation

Every guide for SpudGuard 1.0.0, grouped by what you are trying to do. Start at the [README](../README.md) for an overview.

## Install and set up

| Guide | Use it to |
|---|---|
| [Getting started](public/GETTING-STARTED.md) | Install the manager and gateway, add the first sensor, set up one model investigator and rehearse a rollback |
| [Guided Linux install](public/LINUX-INSTALL.md) | Verify a signed bundle and stage a role with the installer toolkit, then remove it safely |
| [Recommendations](public/RECOMMENDATIONS.md) | Choose hardware, models, notifications and backups (advice, not step-by-step instructions) |
| [Optional configuration](public/CONFIGURATION.md) | Admin unlock, playbooks, bridges, egress, quiet hours and Black Box commands |
| [Hardware and sizing](runbooks/HARDWARE-AND-SIZING.md) | Size the manager, sensors, Black Box and backups, and plan resource changes |
| [Router integrations](routers/ROUTER-INTEGRATIONS.md) | Export flow records from OPNsense, pfSense, OpenWrt, MikroTik RouterOS, UniFi and EdgeRouter |

## Reach the console

| Guide | Use it to |
|---|---|
| [Device access](public/DEVICE-ACCESS.md) | Open the console from a phone, iPad or desktop over a private connection |
| [Windows access and coverage](WINDOWS-ACCESS-AND-COVERAGE.md) | Use the console from a Windows PC and check what the network can see of it |
| [Approval methods](public/APPROVAL-METHODS.md) · [Passkey preview](public/PASSKEY-SETUP.md) | Understand each credential and its limits |

## Operate and respond

| Guide | Use it to |
|---|---|
| [Operator field manual](runbooks/README.md) | Find the right procedure when an alert arrives or an expected one does not |
| [Incident runbooks](runbooks/INCIDENT-RUNBOOKS-16-SCENARIOS.md) | Work through each of the sixteen scenarios: checks, evidence, manual response and recovery |
| [Operations and troubleshooting](runbooks/OPERATIONS-TROUBLESHOOTING.md) | Diagnose sensor silence, enrollment, storage, notifications and provider sign-in |
| [Scenario action playbooks](SCENARIO-ACTION-PLAYBOOKS.md) | See what each scenario may propose, in shadow, and its safety limits |
| [Network host quarantine](NETWORK-HOST-QUARANTINE.md) | Turn on opt-in quarantine safely: Trial, Learning and Live, allowlist, protected infrastructure, emergency stop, network host providers, action playbooks and release. Off by default |
| [Operator checks](../rust/crates/spudctl/OPERATOR-CHECKS.md) | Run the checks that still need a person |

## Understand the design

| Guide | Use it to |
|---|---|
| [System state](SYSTEM-STATE.md) | See what runs, what is off by default and what still needs qualification |
| [AI review](AI-LAYERS-ARCHITECTURE-COMPARISON.md) | Understand the three review lines and their privacy boundaries |
| [FXBot integration](FXBOT-INTEGRATION.md) | Connect FXBot, OpenClaw or an HTTPS webhook as the advisory Line 3 external agent, and check its security |
| [Verdict v2 format](VERDICT-CONTRACT-V2.md) | Read the version 2 answer format, for sites that select version 2. The default is v1 |
| [Roadmap to release](ROADMAP-TO-RELEASE.md) | Follow the thirty steps that led to 1.0.0 and the gates that remain |
| [Upcoming updates](UPCOMING-UPDATES.md) | See planned native Windows and macOS sensors, companion tools and integrations |

## Project

| Document | Contents |
|---|---|
| [Contributing](public/CONTRIBUTING.md) · [Security policy](public/SECURITY.md) | Development and private vulnerability reporting |
| [Share your playbooks](SCENARIO-ACTION-PLAYBOOKS.md#share-your-playbooks) | Contribute a scenario or pack through an issue form or a pull request |
| [Share sanitized cases](COMMUNITY-CASES.md) · [Community cases folder](../community-cases/README.md) | Contribute a reviewed, sanitized case through the issue form or a pull request, or a batch of up to 5,000 (`.jsonl`) through a pull request |
| [Third-party notices](../THIRD-PARTY-NOTICES.md) · [Licence texts](../THIRD-PARTY-LICENSES.txt) | Every locked registry package, its declared licence and the texts found in its archive |
| [Changelog](../CHANGELOG.md) · [Licence](../LICENSE) | Release notes and the Apache License 2.0 |
