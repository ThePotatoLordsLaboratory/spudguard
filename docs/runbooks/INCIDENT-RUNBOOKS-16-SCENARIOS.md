# Incident field manual · 16 scenarios

[Operator index](README.md) · [Sensor and storage troubleshooting](OPERATIONS-TROUBLESHOOTING.md) · [Router telemetry](../routers/ROUTER-INTEGRATIONS.md)

**Start with the case ID, signal code and time in UTC.** Find the code below, check the named sensor and its clock, and preserve the original evidence before making changes. If records disagree, keep the case open. For active harm, have a second operator preserve evidence while the owner directs containment.

| What you see | Start here | Decision that changes the response |
|---|---|---|
| Sign-in failures | [Refusals](#external_brute_force_no_success--password-guessing-or-refused-sign-ins-no-success) or [success](#brute_force_then_login_success--a-login-that-worked-after-password-guessing) | Did a login succeed from the same source? |
| Changes on one machine | [Privilege](#unauthorized_root_shell_or_priv_esc--a-root-shell-or-gain-of-privilege-nothing-explains), [persistence](#service_or_cron_persistence--a-service-scheduled-task-or-listener-was-added), [trust](#trust_or_account_tampering--a-login-key-sign-in-setting-or-account-was-changed) or [decoy](#secret_or_canary_decoy_access--a-watched-secret-was-read-or-a-decoy-was-touched) | Does a signed change explain exactly what happened? |
| Multiple steps | [Burst](#agentic_automated_attacker_burst--attack-steps-faster-and-wider-than-a-persons) or [chain](#cross_source_intrusion_chain--several-intrusion-steps-on-one-machine) | Which machine has local proof of success? |
| Unusual connections | [Sweep](#internal_lan_lateral_sweep--one-inside-device-trying-many-others), [listed peer](#outbound_c2_or_threat_intel_contact--contact-with-a-listed-or-control-server-address), [upload](#suspected_data_exfiltration_or_dns_tunnel--data-may-be-leaving-the-network) or [gateway](#gateway_exploit_against_exposed_service--an-exploit-attempt-against-an-exposed-service) | Which program sent the traffic or answered the request? |
| Missing records or lost data | [Blind sensor](#defense_tool_tampering_or_sensor_blinded--a-defence-tool-was-stopped-changed-or-blinded) or [backups](#storage_or_backup_tampering_ransomware--snapshots-backups-or-storage-are-being-destroyed) | What can an independent source still prove? |
| Changes at the edge | [Device](#rogue_or_unexpected_lan_device--a-device-that-should-not-be-here) or [service](#kev_exploited_service_exposure--a-service-with-a-known-hole-or-newly-exposed) | Who owns the device, and is the service actually exposed? |

## Read the case

The **Signals** list maps codes to a scenario in catalogue v2. A match gives you a question to investigate. **Confirm** lists the other facts you need. The **Floor** is the minimum case severity for a proposal under that scenario. It neither raises the alert severity nor changes what the detector records. Save the original alert and each **Citation** reference in the private case file.

The manager's optional `[ai_layers] enable_scenario_playbooks_shadow` defaults off. After a line 2 review, the first matching code selects the scenario and other matches are retained separately. Review all that apply. An unmatched case gets `no_scenario_match`. The manager keeps up to 256 records in `scenario-playbooks-shadow.json`. A missing playbook model can yield `not_asked` with `no_playbook_model`. These records have `execution: none` and `authority: none`.

**Automated containment is on hold.** Stage A3 requires qualified hardware-key approvals. Stage A4 requires containment and undo drills in an isolated range. A compiled class, an accepted pack or a shadow verdict grants no permission to act. Keep both holds in place.

- **Line 2** can propose only. **Line 3** reviews the same evidence. **Line 4** is a design limit for a future armed, ready system. This build has no line 4 executor. The mode also limits line 3. Each list defines the limits for that line. A reviewer chooses at most one proposal.
- `autonomous_reversible` describes a self-ending action. `autonomous_collect_and_stage` stages changes for approval and permits only a read-only probe under an existing lease without approval. `human_approval_required` leaves all decisions to the owner. Under the current holds, use manual review in every mode.
- `block_address` covers one eligible outside IPv4 source at one machine for 60–900 seconds. There is no default wait. The normal block check requires authenticated local records with 20 failures across at least two accounts in ten minutes and a fresh last record. A listed class alone never satisfies those conditions.
- `restrict_guest` and `isolate_guest` cover one eligible guest for 60–1,800 seconds, capped at 900 on line 4. Both require two agreeing models. The restriction wait is 600 seconds, or 900 wherever line 3 also lists isolation (the cross-source chain, listed destination, data transfer and storage scenarios). Isolation requires critical severity, a 900-second window and owner signature. Owner approval can end a wait early. A denial always stops the action.
- `collect_evidence` describes a fixed probe under an active guest lease. A block grants no lease. The manager returns `no_active_lease_known`. `exact_undo_fix` requires a tested undo and two agreeing models, is shadow-only and returns `no_fix_proposed` here. Neither class has a working execution path in a shipped program. Offline Stage A4 helpers for both exist as library code. They need a verified lease or Q2 hold and a fresh owner hardware approval, and no shipped binary registers them. The Black Box pull below is a separate operator function.

**Stop** for a protected or uncertain target, a lone unauthenticated flow, a readiness hold or refusal, a changed evidence digest, a missing expiry or tested undo, risk of destroying evidence, or an irreversible change. Never contain a hypervisor, gateway, backup system, manager, console, name service, sign-in service or secret store. Confirm every action with the owner and retain an independent way back in.

## Preserve evidence

1. In **Machines → Black boxes**, match the enrolled device and recording state. Check the time span against your case records. A random inspection can select a different sensor. Use a targeted pull for this case. Start with a narrow window covering the lead-up, event and aftermath. Record clock offsets and missing intervals.
2. Use the manager's approved operating account. Set `STATE` to the live manager state directory, `INBOX` to the existing gateway pull inbox, `DEVICE` to the verified 64-hex device ID and `CASE` to a non-sensitive case label, for example `case-042`. Use a short alphanumeric label with optional hyphens. Read the last report first.

```sh
umask 077
spudd blackbox-storage --state "$STATE" --json
```

3. Keep the `box_epoch`, `seq`, `newest_ms`, `received_ms`, recording mode, state and any gap. Coordinate with the person holding an existing case. **Only for a new authorized hold**, run the next command once and check `held`. Repeating it replaces the reason. A hold prevents issuance of new manager clear tickets. It cannot recall an issued ticket or freeze an overwriting ring. Secure a copy promptly.

```sh
spudd blackbox-hold --state "$STATE" --device "$DEVICE" --reason "$CASE"
spudd blackbox-storage --state "$STATE" --json
```

4. Set `FROM_MS` and `TO_MS` to the window bounds in Unix milliseconds, earliest first, within the configured sensor window (two hours by default) and at most 24 hours apart. Set `SOURCES` to the comma-separated subset listed under **Preserve** that the sensor actually records and is enrolled to send. Allowed names are `journal,audit,fim,tail,inventory,net`. Record any omissions. The gateway needs the same inbox, a pull-capable v3 connection and enrollment for each requested source plus `pull` and `blackbox`. Check that the manager is watching for manual work. `[feeds.agents] manual_pull_watch` defaults off.

```sh
spudd pull-blackbox --state "$STATE" --inbox "$INBOX" \
  --device "$DEVICE" --case-id "$CASE" --from-ms "$FROM_MS" --to-ms "$TO_MS" \
  --sources "$SOURCES" --max-records 1024 --max-bytes 2097152 --ttl-seconds 1800
```

5. Keep the returned `pull_id`, device, case and expiry privately. Only one pull can be pending per sensor. On `pull_busy` or an uncertain write, look for the pending request before retrying. A ticket only proves queuing. Match the sensor's `blackbox_pull_result` and manager record to the same device and ID. Confirm `completed`, reason, shipped records and bytes, `truncated` and actual time coverage. An expired request can still receive a late result. Retain refusals and partial results, and split a truncated window into smaller pulls. No records means unknown coverage until accounted for.
6. Retain original event IDs, pulled copies, available segment seals and independent checkpoints. Keep the matching source logs and the evidence digest with a UTC custody log of who handled each copy. Compare hashes after transfer to protected storage. Record any chain break or unavailable verification explicitly. Never clear the box, rotate away remaining logs or paste secrets into a ticket. Router, storage and identity-provider audit records require separate preservation.

For a receipt check on a verified, consistent manager snapshot taken after reconciliation, open its evidence database in [SQLite read-only mode](https://sqlite.org/cli.html). Set `SNAPSHOT` to that private snapshot directory and substitute the returned pull ID for the example. An old snapshot cannot establish current status. Leave the live store and its side files alone.

```sh
sqlite3 -readonly -header "$SNAPSHOT/agent-evidence.sqlite" <<'SQL'
SELECT device, case_id, pull_id, state, reason, shipped_records,
       shipped_bytes, truncated, from_ms, to_ms, updated_ms
FROM agent_blackbox_pulls
WHERE pull_id = 'pull-0123456789abcdef';
SQL
```

## Manual containment

The examples below are **owner-operated Linux nftables** procedures for an authorized maintenance console. Use one only after confirmation, with a known-good rollback, a second access path and someone present to verify release. The temporary rules limit one path for ten minutes. They do not create a SpudGuard lease or isolate a whole guest.

1. Map the event to its current device and path. Check address reassignment, translation, shared services, management access, approved peers, DNS, time, notifications and sensor delivery. Exclude all recovery paths. If any are shared with the suspect path, stop and get an owner decision. Use a trusted router for a compromised host.
2. Use only on a machine where you own the firewall configuration. On managed appliances use the vendor's approved temporary rule workflow with equivalent expiry and rollback. Do not paste Linux commands into a vendor CLI. These examples cover IPv4 only. Local switching, offload and other routes can bypass the routed rule.
3. Substitute verified literals for the documentation addresses and example port. Never interpolate alert text. Choose a fresh table name in place of `sg_case42` throughout. Save the current policy privately with `sudo nft -a list ruleset` and confirm the name is unused. First change `-f -` to `-c -f -` to check the **one** selected batch without applying it. Proceed only if the check succeeds and the owner approves that exact change. A table collision is a stop.

### Inbound

On the **affected Linux guest**, temporarily deny the one confirmed outside source. Exclude owner sessions, internal and special-use addresses, shared relays and every protected address. Never block from a gateway alert alone.

```sh
sudo nft -f - <<'RULES'
create table inet sg_case42
add set inet sg_case42 sg_peers { type ipv4_addr; flags timeout; }
add element inet sg_case42 sg_peers { 198.51.100.15 timeout 10m }
add chain inet sg_case42 sg_in { type filter hook input priority -5; policy accept; }
add rule inet sg_case42 sg_in ip saddr @sg_peers counter drop
RULES
```

### Outbound

On a **trusted Linux guest**, interrupt outbound packets to one verified destination. This affects every local process communicating with that address. Skip a shared or essential destination.

```sh
sudo nft -f - <<'RULES'
create table inet sg_case42
add set inet sg_case42 sg_peers { type ipv4_addr; flags timeout; }
add element inet sg_case42 sg_peers { 203.0.113.27 timeout 10m }
add chain inet sg_case42 sg_out { type filter hook output priority -5; policy accept; }
add rule inet sg_case42 sg_out ip daddr @sg_peers counter drop
RULES
```

### Routed

On an **independently trusted Linux router**, interrupt only the direction from one verified source guest to one destination as seen in the forwarding path. Confirm the path actually traverses this router. The router is the enforcement point and retains its own connectivity.

```sh
sudo nft -f - <<'RULES'
create table inet sg_case42
add set inet sg_case42 sg_clients { type ipv4_addr; flags timeout; }
add element inet sg_case42 sg_clients { 192.0.2.12 timeout 10m }
add chain inet sg_case42 sg_fwd { type filter hook forward priority -5; policy accept; }
add rule inet sg_case42 sg_fwd ip saddr @sg_clients ip daddr 203.0.113.27 counter drop
RULES
```

### Exposure

On the **Linux service guest**, pause inbound traffic to one local address and TCP port after the owner approves the service interruption. Confirm the post-translation port. This affects legitimate clients too. Never use on the management path.

```sh
sudo nft -f - <<'RULES'
create table inet sg_case42
add set inet sg_case42 sg_hosts { type ipv4_addr; flags timeout; }
add element inet sg_case42 sg_hosts { 192.0.2.12 timeout 10m }
add chain inet sg_case42 sg_in { type filter hook input priority -5; policy accept; }
add rule inet sg_case42 sg_in ip daddr @sg_hosts tcp dport 8443 counter drop
RULES
```

### Release

Always run `sudo nft -an list table inet sg_case42` immediately after applying a batch. Record the table handle, rule, addresses, counters and countdown. Confirm normal administration and sensor traffic remain healthy. Use existing independent observations to verify the affected path. If the rule misses the path, record the failure and escalate. Never broaden it by guesswork.

For early rollback or cleanup after expiry, first read back the same table. Check the handle and every object against your record. **Only if you created it successfully and it still belongs exclusively to this case**, remove that one table and verify its absence.

```sh
sudo nft -an list table inet sg_case42
sudo nft delete table inet sg_case42
sudo nft list tables
```

The set element expires automatically. Its table remains until cleanup. Never refresh the timer, flush the ruleset or persist the temporary rule. If risk continues, escalate before expiry for a separate recovery decision. See the [Netfilter command reference](https://netfilter.org/projects/nftables/manpage.html) and [set element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts).

**Before closing any case**, verify release, compare service configuration to a trusted baseline, exercise the intended service and confirm a fresh sensor report. Rotate affected credentials through a trusted channel before restoring trust. Document the result of each check, remaining gaps and the owner's sign-off. Preserve holds until all associated cases and retention obligations permit release. Only the authorized custodian should then use `spudd blackbox-hold --state "$STATE" --device "$DEVICE" --release` and verify the state again.

## Tune a proposal floor

Under **Playbooks → Your custom pack**, keep the previous approved pack and digest, unlock as admin and preview the complete proposed replacement. Preserve earlier restrictions. Keep the pack in its own file, separate from `site.toml`. For example, this raises the first scenario's proposal floor from medium to high while requiring human approval.

```toml
schema = "spudguard.custom-playbooks.v1"
pack_name = "Operator review"
pack_version = 1

[[overrides]]
scenario_code = "external_brute_force_no_success"
severity_floor = "high"
line4_yolo_mode = "human_approval_required"
extra_lookalike_disqualifiers = ["Check for a scheduled password rotation"]
```

1. Match the exact code below. Use at most one override per scenario, up to 16, and keep the file within 64 KiB. The suggestions below are optional. Raising a floor restricts proposals. Continue reviewing lower-severity alerts.
2. Select **Preview what it changes**. Check all differences, including unintended removals. An override can raise a floor, narrow actions, tighten the mode, shorten a timed effect within bounds or lengthen an owner window. It cannot remove corroboration or hard stops. A loosening rejects the whole pack. Added scenarios are advice only.
3. With owner approval, **Ask for this pack**. The manager must already accept requests via `[console_changes]` with an inbox, matching owner-only `model_keys_dir` and `allow_playbook_packs = true`. Check the manager's applied pack digest and `shadow_only` flag. A preview or saved console request alone proves neither acceptance nor enforcement. On refusal, preserve the reason. To revert, preview and request the prior approved pack, or request removal if the prior state was compiled defaults. Verify the resulting state.

## `external_brute_force_no_success` — Password guessing or refused sign-ins, no success

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_reversible`

**Signals** `ssh_password_failure`, `5551`, `5712`, `5763`, `40111`, `sg-product-login-failure-v1`, `nas-signin-failure`, `5404`, `100767`, `sg-privilege-denied-v1`

**Line 2** `block_address` · **Line 3** `block_address` · **Line 4** `block_address`

**Citations** `seed_event`, `login_failure_records`, `login_success_search`

1. **Confirm** Count at least **20 failures on two or more accounts in ten minutes** in the target’s own sign-in records, from one outside address. The newest failure must be under ten minutes old. Search for a success before and after. Any success changes the investigation. Rule out the owner’s current connection, stale saved passwords, a backup job or a local sudo denial with no outside address.
2. **Preserve** Pull `journal,audit,net` for the full failure window and adjacent sign-ins. Save distinct account counts, timestamps, the negative success search and the source-to-target mapping.
3. **Contain** Only for the verified eligible external source, use [Inbound](#inbound) on the single affected machine. If the source is shared or unknown, keep watching and contact the service owner.
4. **Recover** Follow [Release](#release). Confirm expected sign-ins work, inspect later successes and correct any confirmed stale job through its owner. A lower failure count alone cannot rule out access.
5. **Tune** Raise `medium` to `high` for proposals where routine retries are common. Keep the success search and the count, diversity and time requirements.

## `brute_force_then_login_success` — A login that worked after password guessing

**Version** `2` · **Floor** `high` · **Mode** `autonomous_reversible`

**Signals** `40112`, `40101`, `80722`

**Line 2** `restrict_guest`, `block_address`, `collect_evidence` · **Line 3** `block_address`, `restrict_guest`, `collect_evidence` · **Line 4** `restrict_guest`, `block_address`, `collect_evidence`

**Citations** `seed_event`, `login_failure_records`, `login_success_record`, `session_activity`

1. **Confirm** Order failures and a subsequent success from the same address in the host records. Establish that the account, key or address is new to this machine. Ask the owner about a mistype, scheduled retry after rotation or authorized login. Inspect the session for privilege changes, new keys and new services.
2. **Preserve** Pull `journal,audit,fim,net` from before the first failure through the session. Keep the success record, session ID, subsequent process and change records, and the prior-login comparison.
3. **Contain** Prefer limiting the confirmed guest’s active harmful path with [Routed](#routed). If that is unsuitable, [Inbound](#inbound) is an alternative only when the outside source independently qualifies. A source block does not invalidate a session. Have the identity owner revoke the confirmed unauthorized access through the normal recovery process.
4. **Recover** Rotate exposed credentials from a clean system. Verify no unauthorized sessions, accounts, keys or startup entries remain. Complete [Release](#release) and confirm the next expected sign-in.
5. **Tune** Keep `high` and add an extra check for session activity after the success. Require human approval for any proposal involving a shared access path.

## `unauthorized_root_shell_or_priv_esc` — A root shell or gain of privilege nothing explains

**Version** `2` · **Floor** `high` · **Mode** `autonomous_reversible`

**Signals** `100743`, `80721`, `sg-seq-priv-fail-success-file-change-v1`

**Line 2** `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `collect_evidence` · **Line 4** `restrict_guest`, `collect_evidence`

**Citations** `seed_event`, `process_parentage`, `session_records`, `announced_changes`

1. **Confirm** Use the sensor record to identify a real gain of root, the parent process, initiating user and command. Require a second local record such as an odd login, a prior refusal or a changed file. Check declared windows, routine bindings, upgrade scripts, backup hooks, approved tools and remote admin work. A refusal alone is insufficient.
2. **Preserve** Pull `audit,journal,fim,net` covering parent and child processes, leading session, privilege transition and later writes. Keep the change schedule alongside them.
3. **Contain** Treat local commands on the suspect guest as unreliable. Use [Routed](#routed) from a trusted control point for one verified harmful path. If there is no such path, escalate for an attended guest recovery plan. Avoid killing an unidentified privileged process.
4. **Recover** Rotate affected credentials and compare accounts, startup entries and binaries with trusted records. If trust cannot be established, restore a verified clean guest in isolation. Prove reporting independently and complete [Release](#release).
5. **Tune** Retain `high` or use `critical` for proposals if privileged maintenance is frequent. Require an exact job receipt and a second local record either way.

## `service_or_cron_persistence` — A service, scheduled task or listener was added

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_collect_and_stage`

**Signals** `100766`, `sg-service-persistence-v1`, `sg-net-listener-new-v1`

**Line 2** `exact_undo_fix`, `restrict_guest`, `collect_evidence` · **Line 3** `exact_undo_fix`, `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `file_change_record`, `announced_changes`, `session_records`

1. **Confirm** Compare the exact path and content against announcements and package receipts. Verify it runs as root or from a user-writable location, and find a nearby unusual login, process or connection on that machine. Check the writer, command, runtime user and listener. A familiar name cannot establish provenance.
2. **Preserve** Pull `fim,audit,journal,inventory,net` spanning the write and first run. Preserve before-and-after hashes, metadata, unit or task definition and related install receipts. Treat definitions as sensitive.
3. **Contain** Use [Exposure](#exposure) for a confirmed unexpected TCP listener or [Routed](#routed) for a verified harmful outbound path. Stage a reversible restoration of the approved definition with its service owner. Never disable a defence tool or delete an unfamiliar file on sight.
4. **Recover** Rotate affected credentials and have the owner restore the trusted configuration. Compare task schedules, listeners and start records through the next expected run. Complete [Release](#release) and verify the unauthorized entry stays absent.
5. **Tune** Raise `medium` to `high` for action proposals on busy build hosts. Add a lookalike check matching package provenance, path and content together.

## `trust_or_account_tampering` — A login key, sign-in setting or account was changed

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_collect_and_stage`

**Signals** `sg-trust-change-v1`, `sg-account-change-v1`, `80718`, `80720`

**Line 2** `exact_undo_fix`, `restrict_guest`, `collect_evidence` · **Line 3** `exact_undo_fix`, `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `file_change_record`, `session_records`, `announced_changes`

1. **Confirm** Confirm the local change and identify the session that made it. Require a new source, new account or unexplained privilege gain and no matching signed receipt or announcement. Check planned key rotation, owner changes and package-created accounts. Determine whether the changed access has since been used.
2. **Preserve** Pull `fim,audit,journal` for the change and later sign-ins. Record fingerprints, permission changes, account state and actor IDs. Keep key material and password data out of the working notes.
3. **Contain** Preserve a tested owner recovery login. If the affected guest has a verified harmful path, use [Routed](#routed). Have the identity owner suspend unauthorized access through approved controls. Never remove the only recovery key or lock the account needed to undo a change.
4. **Recover** Restore verified trust settings with the owner, rotate compromised credentials and invalidate affected sessions. Check the approved access list and audit the next sign-ins after [Release](#release).
5. **Tune** Keep `medium` and require `human_approval_required` for account changes. Add an explicit independent recovery-access check.

## `secret_or_canary_decoy_access` — A watched secret was read or a decoy was touched

**Version** `2` · **Floor** `high` · **Mode** `autonomous_collect_and_stage`

**Signals** `sg-internal-canary-v1`, `sg-secret-decoy-read-v1`, `sg-secret-path-touch-v1`, `sg-secret-path-unresolved-v1`, `sg-uid-change-v1`

**Line 2** `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `reader_identity`, `declared_readers`

1. **Confirm** Check whether the original event marks a routine reader. Identify the program, user and secret category or the inside peer that reached a decoy. Require a second record linking the same program, user or peer. Exclude known backups, indexers, security scans, owner tests and upgrades that changed the reader identity.
2. **Preserve** Pull `audit,journal,net,fim` around the touch and second record. Preserve process identities, access metadata and the declared-reader list. Never copy a secret into evidence notes or open the decoy to reproduce the alert.
3. **Contain** A touch alone warrants review only. For corroborated misuse, interrupt an identified transfer with [Outbound](#outbound) or [Routed](#routed). Contact the credential owner privately. Leave the secret store and decoy intact.
4. **Recover** Inventory credentials potentially exposed, rotate them through their owners and check for later use, unauthorized readers and persistence. Verify the declared reader still works after [Release](#release).
5. **Tune** Keep `high`. Add a lookalike check for the specific approved reader and its maintenance window. Never exempt all reads by an account.

## `agentic_automated_attacker_burst` — Attack steps faster and wider than a person's

**Version** `2` · **Floor** `high` · **Mode** `autonomous_reversible`

**Signals** `sg-agentic-credential-chain-v1`

**Line 2** `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `collect_evidence` · **Line 4** `restrict_guest`, `collect_evidence`

**Citations** `seed_event`, `correlated_records`, `session_activity`

1. **Confirm** List the attempted steps, machine count and elapsed seconds. Separate unsuccessful contacts from a sensor-confirmed successful login or suspicious process on a reached guest. Exclude announced drills, monitoring, inventory work and multiple machines behind one translated address. Flow counts alone are insufficient.
2. **Preserve** Pull `journal,audit,net,fim` for the same UTC interval on each relevant enrolled guest, keeping a separate device ID and timeline per pull. Preserve correlation IDs and local success records.
3. **Contain** Use [Routed](#routed) only for a proven active path from a guest whose own records show it was reached. Ask the affected service owner to address confirmed unauthorized sessions. Do not restrict every probed system.
4. **Recover** Rotate credentials used on compromised guests and inspect each for unauthorized access paths. Reconcile the reached and attempted lists, confirm reporting from each and complete [Release](#release).
5. **Tune** Keep `high` and add an announced-drill check tied to the time, machines and actual tool. Never substitute speed for proof of success.

## `cross_source_intrusion_chain` — Several intrusion steps on one machine

**Version** `1` · **Floor** `high` · **Mode** `autonomous_reversible`

**Signals** `sg-chain-auth-exec-persist-v1`, `sg-chain-priv-persist-v1`, `sg-chain-new-admin-path-v1`

**Line 2** `isolate_guest`, `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `isolate_guest`, `collect_evidence` · **Line 4** `restrict_guest`, `collect_evidence`

**Citations** `seed_event`, `correlated_records`, `announced_changes`, `session_activity`

1. **Confirm** Reconstruct the ordered chain from separate records tied to one verified machine. Include the actor, source and time of each step. Rule out an expected login followed by approved admin work or an upgrade. Check specifically for a signed receipt covering the last change.
2. **Preserve** Pull `journal,audit,fim,net` for the earliest step through the last change. Save original IDs, times, file hashes, session references and change history. Count duplicate copies only once.
3. **Contain** Use [Routed](#routed) to restrict a known active path first. Any broader isolation belongs to a separate critical-case owner decision. If one link is unverified, preserve the records and obtain the missing corroboration.
4. **Recover** Rotate affected credentials, have the owner reverse confirmed unauthorized changes from trusted baselines and verify they do not recur at restart or the next scheduled run. Complete [Release](#release).
5. **Tune** Keep `high` for review and tighten proposals to `critical` if needed. Add a check that the final change matches the approved receipt exactly.

## `internal_lan_lateral_sweep` — One inside device trying many others

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_collect_and_stage`

**Signals** `internal_peer_fanout`, `management_port_sweep`, `internal_sweep_on_management_ports`, `cross_subnet_lateral`, `admin_sweep`, `horizontal_scan`, `vertical_scan`, `new_admin_path`, `100701`, `100702`, `100705`, `100708`, `sg-net-scan-burst-v1`, `sg-net-watch-port-v1`, `sg-management-auth-v1`, `sg-agentic-recon-burst-v1`, `sg-agentic-control-plane-probe-v1`

**Line 2** `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `flow_summary`, `endpoint_confirmation`, `device_inventory`

1. **Confirm** Identify the source device through inventory and lease history. Require a source or destination sensor to corroborate the same interval. Count targets and ports, compare prior behavior and check monitors, inventories, backups, discovery jobs, owner scans, moved devices and shared addresses. Resolve outside traffic separately.
2. **Preserve** Pull `net,audit,journal` from the source and the best-confirmed target. Keep the flow summary, timestamps, assignment history and target-side program or sign-in record.
3. **Contain** If the source is a confirmed eligible guest, use [Routed](#routed) for an affected routed pair or [Outbound](#outbound) for a local path from a trusted guest. A switch, gateway or host running other guests is never the target.
4. **Recover** Complete [Release](#release). Confirm ordinary discovery still works, compare the source program to its approved baseline and review each reached target for successful access. Continue as a separate case where access occurred.
5. **Tune** Raise `medium` to `high` for proposals in discovery-heavy environments. Add a check against the exact authorized discovery job, its targets and its schedule.

## `outbound_c2_or_threat_intel_contact` — Contact with a listed or control-server address

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_collect_and_stage`

**Signals** `threat_intel_contact`, `100709`, `gateway_malware_list`, `gateway_reputation`, `suspicious_outbound_port`, `untrusted_outbound_port`, `100710`, `100711`, `dns_nxdomain_dga`

**Line 2** `isolate_guest`, `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `isolate_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `flow_summary`, `intel_list_entry`, `endpoint_confirmation`

1. **Confirm** Verify that the guest initiated contact and received an answer or repeatedly tried. Require a local sensor to identify the program. Check direction, frequency, bytes each way, listing source and age. Exclude inbound noise, stale entries, shared hosting, relays and a security tool retrieving the list.
2. **Preserve** Pull `net,audit,journal,inventory` around the first contact and repeats. Keep process identity, flow records and a dated copy of the applicable listing. Preserve DNS context separately where available.
3. **Contain** For a confirmed harmful dedicated destination, use [Outbound](#outbound) or [Routed](#routed). For a shared destination, stop at the owner’s application controls and ask for a narrower decision. Never deny an entire provider on a reputation hit.
4. **Recover** Rotate exposed credentials and address the unauthorized program through a trusted restore or approved repair. Check startup paths and watch past the previous reconnect period after [Release](#release). Verify normal application traffic.
5. **Tune** Retain `medium` and add checks for list age and local process attribution. Raise the proposal floor to `high` if shared-service matches are common.

## `suspected_data_exfiltration_or_dns_tunnel` — Data may be leaving the network

**Version** `2` · **Floor** `medium` · **Mode** `autonomous_collect_and_stage`

**Signals** `large_upload`, `100706`, `upload_ratio_exfil`, `bytes_out_spike`, `dns_tunnel_entropy`, `dns_volume_spike`, `dns_doh_bypass`, `dns-client-outlier`

**Line 2** `isolate_guest`, `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `isolate_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `flow_summary`, `usual_traffic`, `endpoint_confirmation`

1. **Confirm** Compare direction, amount, timing and destination to this device’s usual traffic. Require a local program record or a matching login or file access. Check backup, sync, release, photo and media jobs, encrypted resolvers and sampling. Treat sampled byte totals as estimates. Establish whether transfer continues.
2. **Preserve** Pull `net,audit,journal,fim` around the deviation. Keep baseline intervals, sampling details, access metadata and destination summaries. Preserve resolver logs separately with restricted access. Record the potential data categories without copying payloads.
3. **Contain** For an active confirmed transfer to a dedicated peer use [Routed](#routed) or [Outbound](#outbound). Protect shared resolvers. For a completed transfer, escalate exposure assessment to the data owner immediately. A later rule cannot recall data.
4. **Recover** Account for affected data, permissions and credentials. Verify sanctioned transfers and normal resolver behavior after [Release](#release). Keep unresolved scope or missing time coverage open even if traffic subsides.
5. **Tune** Keep `medium` and add a check matching the backup or upload window to the actual program and destination. Use `high` as a proposal floor only with continued review of smaller anomalies.

## `gateway_exploit_against_exposed_service` — An exploit attempt against an exposed service

**Version** `2` · **Floor** `high` · **Mode** `autonomous_collect_and_stage`

**Signals** `gateway_exploit`, `gateway_response`, `100742`, `100763`, `31106`, `31168`, `31169`

**Line 2** `block_address`, `restrict_guest`, `collect_evidence` · **Line 3** `block_address`, `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `block_address`, `restrict_guest`

**Citations** `seed_event`, `signature_record`, `service_version`, `endpoint_confirmation`

1. **Confirm** Verify on the target that the request arrived or caused an observable result. Confirm the running service and affected build. Compare the signature, direction and response with storage traffic, unrelated scans, a patched service and authorized tests. Search local records for a resulting process, write or connection.
2. **Preserve** Pull `tail,journal,audit,fim,net,inventory` where available. Keep gateway signature and endpoint records, exposure mapping, package provenance and response timing. Separate an attempt from a proved compromise.
3. **Contain** Never block solely on a gateway signature. With local corroboration and independent address eligibility, use [Inbound](#inbound). Restrict a guest path with [Routed](#routed) only after confirming the attempt succeeded. Escalate a vulnerable but uncompromised service to its owner for a reviewed fix.
4. **Recover** Rotate exposed credentials, verify persistence is absent and check the running build after a vendor-approved repair or restore. Confirm intended access and normal logs after [Release](#release).
5. **Tune** Keep `high`, add a vendor-build check and require a separate local success record before proposing a guest restriction.

## `defense_tool_tampering_or_sensor_blinded` — A defence tool was stopped, changed or blinded

**Version** `2` · **Floor** `medium` · **Mode** `human_approval_required`

**Signals** `sg-defender-failure-v1`, `sg-source-loss-v1`, `sg-unreadable-line-v1`, `sg-blackbox-loss-v1`, `sg-blackbox-local-clear-v1`, `80702`, `80704`, `80705`, `506`, `gw-ips-mode-change`

**Line 2** `restrict_guest`, `collect_evidence` · **Line 3** `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `source_health`, `last_record_before_gap`, `announced_changes`

1. **Confirm** Obtain independent evidence that the tool is down, altered or silent now. Identify the last good record and first gap. Check maintenance, clean update restarts, shutdown, relocation, upstream connectivity, manager restarts and queue saturation. Inspect the last reporter and independent witnesses.
2. **Preserve** Pull available `journal,audit,fim,inventory,net` around both edges of the gap. Preserve the last heartbeat, independent checkpoints, loss or local-clear record, neighbor evidence and exact missing interval. If the sensor cannot answer, record the failure and protect off-host copies.
3. **Contain** Owner decision required. Restore visibility through an independent trusted path. Only if another witness confirms harmful traffic from an eligible guest may the owner use [Routed](#routed). Never use the blind machine as the sole verifier, restart it blindly or clear records to create space.
4. **Recover** Rotate affected credentials and first prove fresh authenticated sensor delivery from a verified build. Check for continued tampering, compare sequence continuity and test service health after [Release](#release). Leave the historical gap visible.
5. **Tune** Retain `medium` and human approval. Add the expected restart duration and independent heartbeat check to the review. Silence must never become a blanket maintenance exemption.

## `storage_or_backup_tampering_ransomware` — Snapshots, backups or storage are being destroyed

**Version** `1` · **Floor** `medium` · **Mode** `human_approval_required`

**Signals** `nas-delete`, `nas-snapshot-task-gone`, `nas-snapshot-stale`, `nas-free-space-jump`, `nas-admin-change`

**Line 2** `isolate_guest`, `restrict_guest`, `collect_evidence` · **Line 3** `isolate_guest`, `restrict_guest`, `collect_evidence` · **Line 4** `collect_evidence`, `restrict_guest`

**Citations** `seed_event`, `storage_audit_records`, `last_good_copy`, `session_records`

1. **Confirm** Obtain the storage system’s own audit naming the account, source and deleted objects. Require ongoing deletions or an unusual process or login on a writer. Exclude documented pruning, ordinary retention, migrations and renamed or rescheduled snapshot tasks. Locate the last independently good copy.
2. **Preserve** Pull `audit,journal,net,fim` on the identified writer around the earliest change. Secure storage audit records, backup manifests, snapshot task history, deletion timeline and last-good-copy evidence independently before restore.
3. **Contain** Owner decision required. For a confirmed unprotected writer, use [Routed](#routed) from that writer to the affected destination only, checking that recovery traffic remains possible. Ask the storage owner to suspend that writer’s access. Never target the storage server or delete suspect copies.
4. **Recover** **Verify an independent backup before restoring anything.** Restore to a separate isolated destination first. Check representative files, hashes, permissions and service consistency. Rotate compromised credentials, check the writer for persistence, verify new backups and complete [Release](#release) before normal writes resume.
5. **Tune** Keep `medium` and human approval. Add an exact retention-job comparison and independent-copy check. A stale task alert still needs investigation even without proven deletions.

## `rogue_or_unexpected_lan_device` — A device that should not be here

**Version** `2` · **Floor** `medium` · **Mode** `human_approval_required`

**Signals** `new_device`, `new_device_sensitive`, `untrusted_admin_attempt`, `100703`, `100704`, `100707`

**Line 2** `collect_evidence` · **Line 3** `collect_evidence` · **Line 4** none

**Citations** `seed_event`, `device_inventory`, `flow_summary`

1. **Confirm** Check change history, active leases, inventory, owner confirmation and the point of attachment. Require an unrecognized device **and** either a sensitive network or attempted access to an admin service. Exclude randomized hardware addresses, visitors, new purchases and recently provisioned guests.
2. **Preserve** Pull `net,journal,audit` on enrolled machines the device reached. Preserve assignment times, switch or access-point records and matching target-side events separately. An unknown device cannot supply an enrolled sensor’s evidence.
3. **Contain** Line 4 has no class here. Report the location and targets to the owner. Only after independent attribution and explicit approval may a network operator use [Routed](#routed) for a specific harmful path through a controlled router. For same-segment traffic, refer the verified attachment to its owner. Do not shut a shared uplink.
4. **Recover** Have the owner confirm identity or document unresolved unauthorized access. Correct inventory only after verification, rotate affected credentials and confirm reporting from reached machines. Verify [Release](#release) and the intended network placement.
5. **Tune** Keep `medium` with human approval and add a current lease and identity comparison. Do not permanently trust a device solely by a hardware address.

## `kev_exploited_service_exposure` — A service with a known hole, or newly exposed

**Version** `2` · **Floor** `medium` · **Mode** `human_approval_required`

**Signals** `100721`, `100722`, `gw-forward-change`, `gw-upnp-change`, `gw-wan-ipv6-change`, `gw-remote-management-change`

**Line 2** `exact_undo_fix` · **Line 3** `exact_undo_fix` · **Line 4** none

**Citations** `seed_event`, `installed_version`, `advisory`, `exposure_record`

1. **Confirm** Compare the exact installed build to the vendor’s affected and fixed builds, including backports. Verify the service is running and existing firewall, forwarding and access records show reachability from the relevant side. Exclude dormant packages and announced changes. If there is evidence of successful use, investigate compromise as well.
2. **Preserve** Pull `inventory,journal,fim,net` from the service guest around the change. Preserve the vendor advisory, installed and running versions, service state, prior exposure baseline and router change history. Include IPv6 as a separate path.
3. **Contain** Line 4 has no class here. With owner approval, use [Exposure](#exposure) for one eligible IPv4 TCP service while preparing the vendor fix. Have the network owner address any other exposed paths with a reviewed rollback. Do not interrupt shared management access.
4. **Recover** Verify the fixed running build or the approved closure of the exposure. Check the intended service path and compare all forwarding and IPv6 policies with the baseline after [Release](#release). Check for prior misuse and rotate affected credentials before trust.
5. **Tune** Keep `medium` and human approval. Add a check for the exact vendor package revision and effective reachability. A listing alone cannot establish an affected build or an intrusion.
