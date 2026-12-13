# Scenario action playbooks

**In 1.0.0 the scenario path is shadow only, off by default, and not qualified. Nothing here acts.**

> **Looking for playbooks that can act?** The four built-in **action playbooks**
> (`quarantine_and_line3_inspect`, `persistence_quarantine_and_repair`, `lateral_movement_quarantine`
> and `forensic_capture_only`) belong to opt-in network host quarantine, not to this page. Only they
> can act, and only in **Live** mode behind Admin Mode, an allowlist that starts empty and protected
> infrastructure. See [Built-in action playbooks](NETWORK-HOST-QUARANTINE.md#built-in-action-playbooks).
The [compiled catalogue](../rust/crates/spud-response/src/scenario_playbooks/mod.rs) describes sixteen incident classes.
With `[ai_layers] enable_scenario_playbooks_shadow` the manager records how the catalogue would
evaluate a case after Line 2 review. It proposes and applies nothing live. Line 4 is not built.
A permitted evaluation is not an approval.

## Preview a custom pack

Open `/playbooks` with a signed-in session. Unlock admin settings for protected operations.
Select TOML or JSON and supply at most 64 KiB. Review the dry-run diff before requesting a change.
A pack may raise a severity floor, remove an action, shorten its duration or lengthen the operator
window. One loosening rejects the pack. Added scenarios are advisory and name no actions.

The console can export a sanitized pack without operator notes. Inspect it before sharing.
With `allow_playbook_packs` and the shared private directory configured, the manager rechecks
the file digest, name and limits. A stored pack does not prove that shadow evaluation consumed it.
The per-alert [triage path](../rust/crates/spudd/LIVE-ARCHITECTURE.md) is separate.

## Who decides

Line 2 can describe at most one action class. The scenario critic would review the same evidence.
The current manager supplies no model to that critic. An external agent cannot cast the required
second vote. A future autonomous mode exists as catalogue data only. There is no arming switch.
`collect_evidence` and `exact_undo_fix` are contract classes. Stage A4 remains on HOLD. Offline library helpers require the applicable verified lease or Q2 hold and fresh owner hardware approval. No shipped program registers them. Autonomous enforcement remains disabled. That hold covers the `spud-execd` path only; the opt-in action playbooks above are described in [Network host quarantine](NETWORK-HOST-QUARANTINE.md).
A recorder pull is a separate read-only inspection.

## The 16 scenarios

The following checks help an operator interpret a match. Codes are identifiers, not commands.

| # | Scenario and code | Check before drawing a conclusion | Recovery priority |
|---|---|---|---|
| 1 | **Password guessing or refused sign-ins, no success** `external_brute_force_no_success` | The owner, a stale saved password or a mistyped sudo. A refused sudo names no address, so it blocks nothing | Confirm the block ended |
| 2 | **A login that worked after guessing** `brute_force_then_login_success` | Someone who mistyped | Rotate credentials |
| 3 | **Root shell or gain of privilege** `unauthorized_root_shell_or_priv_esc` | Scheduled tasks, upgrades, the owner at work. A wrong password alone never counts | Rotate credentials |
| 4 | **Service, task or listener added** `service_or_cron_persistence` | Package upgrades | Rotate credentials, then prove it was removed |
| 5 | **Login key, sign-in setting or account changed** `trust_or_account_tampering` | Locking the owner out | Rotate credentials, then prove it was removed |
| 6 | **Secret read or decoy touched** `secret_or_canary_decoy_access` | Backups and indexers. A touch alone never contains | Rotate credentials |
| 7 | **Faster and wider than a person** `agentic_automated_attacker_burst` | The owner's own scan. Counts, probes and refusals alone never contain | Rotate credentials |
| 8 | **Several intrusion steps on one machine** `cross_source_intrusion_chain` | Planned admin work | Rotate credentials |
| 9 | **One inside device trying many others** `internal_lan_lateral_sweep` | Monitors. Network flow alone never contains | Confirm release |
| 10 | **Contact with a listed or control-server address** `outbound_c2_or_threat_intel_contact` | Shared addresses, old list entries | Rotate credentials |
| 11 | **Data may be leaving** `suspected_data_exfiltration_or_dns_tunnel` | Backups and photo sync | Confirm release |
| 12 | **Exploit attempt on an exposed service** `gateway_exploit_against_exposed_service` | Backup traffic with the same text | Rotate credentials |
| 13 | **Defence tool stopped or blinded** `defense_tool_tampering_or_sensor_blinded` | An update's clean restart. A blind machine cannot show that an action worked | Rotate credentials, then prove the sensor reports |
| 14 | **Snapshots, backups or storage destroyed** `storage_or_backup_tampering_ransomware` | The owner pruning. The storage server is never a target | Prove an independent backup before any restore |
| 15 | **A device that should not be here** `rogue_or_unexpected_lan_device` | A known device with a new hardware address | Confirm whose it is |
| 16 | **Known hole or new exposure** `kev_exploited_service_exposure` | A build that already carries the fix | Confirm the fix |

## Hard stops and recovery

Require fresh evidence, a known target, trusted time, a safe return path and a bounded effect.
Missing facts, protected assets and an operator refusal stop a proposed change. Keep the
separate executor disabled until **Stage A3** physical FIDO2 approval and **Stage A4**
disposable-guest drills on an isolated network are qualified. Releasing a lease alone cannot
prove that credentials, services or a baseline are safe.

See [configuration](public/CONFIGURATION.md) and [operator checks](../rust/crates/spudctl/OPERATOR-CHECKS.md).

## Share your playbooks

Have you tuned a scenario, written a custom pack or worked out a runbook that fits a home lab?
Please share it with the community, so that it can help other operators and perhaps join the
compiled catalogue.

1. **Open a Playbook Submission issue.** Use the
   [Share or propose a playbook](../.github/ISSUE_TEMPLATE/playbook-submission.yml) form for a
   scenario, a trigger pattern or a JSON or TOML pack. You do not need Git.
2. **Send a pull request.** Complete the playbook checklist in the
   [pull request template](../.github/PULL_REQUEST_TEMPLATE.md).

Use synthetic data only: reserved documentation addresses such as `192.0.2.10` and names such as
`nas.example.test`. Remove personal IPs, hostnames, MAC addresses and credentials. Preserve the
shadow-only boundary described above: a pack may only tighten, and added scenarios are advisory and
name no actions. Check every pack in the [`/playbooks` dry run](#preview-a-custom-pack) before you
share it. See also [Contributing](../CONTRIBUTING.md#share-your-playbooks).
