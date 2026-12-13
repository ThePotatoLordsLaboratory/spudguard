# Operations and troubleshooting

[Field manual](README.md) · [Incident procedures](INCIDENT-RUNBOOKS-16-SCENARIOS.md) · [Router setup](../routers/ROUTER-INTEGRATIONS.md) · [Capacity planning](HARDWARE-AND-SIZING.md)

**If the last good observation is old, record the gap first.** Silence can mean lost visibility. Keep UTC times, fault codes, the last accepted sequence and any incomplete case. Do not erase a queue, reset a counter or re-enrol a machine to make a warning disappear.

| Symptom | Start here | Proof to seek |
| --- | --- | --- |
| All machines went quiet | [Manager health](#manager-health) | Two fresh samples, stable start time, input moving |
| Certificate or first contact failed | [Enrollment and mTLS](#enrollment-and-mtls) | Expected key, admitted device, first stored record |
| One sensor or source stopped | [Sensor silence](#sensor-silence) | New records from the affected source and advancing acknowledgement |
| Flow chart empty or feed stale | [Telemetry](#telemetry) | Accepted input and a current downstream reading |
| Box nearly full or collection stopped | [Black Box](#black-box) | Evidence in custody, fresh reporting and a new record |
| Database busy or disk filling | [SQLite](#sqlite) | Writes resume and waits stop increasing |
| Model sign-in loops | [Provider sign-in](#provider-sign-in) | Correct account connected and reviewer health checked separately |
| Missing phone message | [Notifications](#notifications) | Publisher result and independently confirmed receipt |
| Backup exists but recovery is uncertain | [Restore drill](#restore-drill) | Matching digest and a successful isolated restore |
| Building dashboards | [Metrics](#metrics) | Current samples with known scope and reset boundaries |

Use a private terminal on the appropriate machine. Set shell variables to **absolute paths** from your installation. `STATE` is the manager state directory, `SITE` the active site TOML and `UNIT` the unit being inspected. Use the account responsible for each service. Keep local data files at `0600` and private directories at `0700` unless a documented shared output requires different permissions. Never paste raw journals, health files, case exports, URLs with queries, certificates, device IDs or notification topics into a public report.

## Manager health

1. Check the service and storage. Read existing records before restarting anything. The following commands inspect state locally. The journal can contain sensitive data.

   ```sh
   date -u
   systemctl show "$UNIT" -p ActiveState -p SubState -p NRestarts -p Result
   journalctl -u "$UNIT" --since '15 minutes ago' --no-pager -n 60
   df -h "$STATE"
   df -i "$STATE"
   ```

2. Take two samples of `health.json` at least one normal rewrite interval apart, typically about 30 seconds. This excerpt omits machine labels. A missing value prints as `None`.

   ```sh
   python3 -I -B - "$STATE/health.json" <<'PY'
   import json, sys, time
   with open(sys.argv[1], encoding="utf-8") as stream:
       h = json.load(stream)
   if h.get("schema") != "spudguard.shadow-live.health.v1":
       raise SystemExit("unexpected health schema")
   print("age_seconds", round(time.time() - h["generated_at"]))
   for key in ("started_at", "execution", "publication", "model", "last_error",
               "poll_failures_in_a_row", "store_waits", "paused_polls",
               "holding_batch", "skipped_after_wait", "last_upkeep_error"):
       print(key, h.get(key))
   print("bytes_behind", h.get("source", {}).get("bytes_behind"))
   print("gaps", h.get("counters", {}).get("gaps"))
   PY
   ```

3. Check `generated_at` against the current UTC clock. A negative age calls for a clock check. The stall checker's defaults are `max_age_seconds = 180`, `max_bytes_behind = 16777216` and `repeat_seconds = 21600`. A configured checker can use other values. A first stale sample already merits investigation. Paging has its own persistence and repeat rules.
4. Compare `started_at` before interpreting counters. If it changes, look for restart loops, resource kills or rejected configuration. With an unchanged start, rising `source.bytes_behind` means the reader is losing ground. During rotation `source.finishing_replaced_file` can stay true while the previous file drains. Preserve both files. Rising `counters.gaps` or `skipped_after_wait` requires an incident note even after the reader catches up.
5. Check `hot_cases` against `hot_capacity_events`, `cold.waiting_records`, `cold.sealed_parts` and `cold.part_limit`. If `holding_batch` persists or `paused_polls` grows, check disk, archive capacity and `last_upkeep_error`. Correct the blocked storage path with its owner. Leave retention and historical failures intact.

In live shadow, `execution` must read `none`. `publication` can be `none` or `shadow_notify`. Confirm both against the approved installation. A model review, a suggested action and an executed response are separate events. If `review.state` is `fault`, use `review.fault`, the permit state and the qualified profile digest before investigating transport. A missing optional `review_action` section means no action review is reporting. A recorded `would_act` changes nothing.

### When the dashboard disagrees

| Observation | Which evidence to use |
| --- | --- |
| CPU meter blank despite fresh sensor health | This build can emit `cpu_millicores` while the manager looks for `cpu_cores`. Missing CPU is unknown. Use [local measurements including helpers](HARDWARE-AND-SIZING.md#measure-the-sensor-and-its-helpers-together) before changing capacity. |
| Overview says all boxes are recording | Health includes up to 16 detail rows. The Overview can count only those rows for gaps and near-full boxes. Check `feeds.agents.blackbox_storage_summary` for `sensors`, `shown`, `omitted`, `fill_90_percent` and `needs_attention`. Reconcile [the storage view](#black-box) with enrolled sensors. Even that view is bounded at 64 and a sensor without a report is still unverified. |
| Daily review count reads zero or off | Inspect `not_available` for `closing_and_actions`. When the combined ledger read fails, review history can look empty. Preserve the gap and compare current health with an independently recorded interval before counting calls or inferring a change of mode. |

## Enrollment and mTLS

Set `PKI` to the certificate authority directory, `FLEET` to the fleet list and `MACHINE` to the single reviewed fleet entry. Use the authorized administration machine. Fleet status contacts configured systems.

```sh
spudctl --help-fleet
spudctl pki status --dir "$PKI"
spudctl site device list --site "$SITE"
spudctl fleet plan --list "$FLEET" --machine "$MACHINE"
spudctl fleet status --list "$FLEET" --machine "$MACHINE"
```

| Failure | Check and correct |
| --- | --- |
| Certificate expired or not yet valid | Compare UTC clocks on both ends. Check `expired` and `renew_due`. Leaf validity is 365 days and the renewal warning begins with less than 30 days left. Preview `spudctl fleet renew --list "$FLEET" --machine "$MACHINE"`. Use the approved renewal procedure, then confirm the new serial is loaded. |
| Wrong gateway name or pin | Match the configured server name to the gateway certificate DNS name. Compare `manager_spki_pin` with the independently trusted gateway `key_sha256` in PKI status. Even `--gateway-cert-sha256` on `fleet add-sheet` takes the public-key pin. Hashing the certificate file gives a different value. Stop on an unexplained key change. |
| Handshake succeeds but no delivery | Compare the sensor's public-key-derived device ID with the gateway admission record and the site's device mapping. Check enabled sources, the expected sender address and the gateway delivery queue. A site label alone grants no admission. |
| Address changed or ID unknown | Confirm ownership and the new lease independently. Review the fleet plan and the existing enrollment before requesting any change. Keep host pins and source restrictions. Never copy another sensor's key, reissue blindly or remove a device as a diagnostic step. |

A routine renewal reuses the key. Treat a changed device ID as a separate identity investigation. Verify that the intended gateway and sensor report again, the same ID is named and a new record reaches the manager. Use `spudctl config-check` only for the **release configuration**.

## Sensor silence

1. **Find the scope.** Under `agent_devices.named[]` compare `delivered`, `silent_seconds`, `named_seconds` and `held`. A sensor that has never delivered has no silence age. Compare `agent_devices.id_check` with the expected mapping. A deliberate hold must remain in place. The default `[feeds.agents] silent_after_seconds` is 900, with an accepted range of 300 to 604800.
2. **Check the source.** A heartbeat alone does not establish coverage. Read `health.failing_count`, `health.failing_sources`, `health.rich_age_seconds` and `health.fault_latched` on that row. For `journal_native_no_files` check the journal exists and the approved reader has access. For `journal_source_silent` check whether the system wrote entries while the reader saw none. For file-watch losses compare configured roots, reader status and missed intervals. Preserve the latch and look for `fault_recovered` where supported.
3. **Follow the record.** Check the local service, gateway acceptance and `feeds.agents` in sequence. If `files_behind` increases, check the export path and reader. If `acknowledgement.state` differs from `written`, inspect the configured acknowledgement path and permissions. Never advance it by hand. Duplicates after a retry are different from missing sequences. Record any increase in `sequence_gaps` or `gaps`.
4. **Check capacity.** `store_full` can stop reading and acknowledgement. Check `feeds.agents.store.fill`, `store.ageing.state`, `archive_fill` and the last error under ageing. For `archive_full` preserve sealed parts and arrange additional approved capacity. If `agent_cases.undecided` grows despite current input, investigate review and case storage separately.
5. **Confirm repair.** Observe a fresh record from the affected source, a current rich health report and downstream acknowledgement. Document the missing interval even after normal rates return. Unexpected blindness belongs in the [incident manual](INCIDENT-RUNBOOKS-16-SCENARIOS.md).

## Telemetry

Read [the router recipes](../routers/ROUTER-INTEGRATIONS.md) before changing a sender. Check each boundary independently.

| Reading | Interpretation and next check |
| --- | --- |
| Flow health `generated_at_unix` fresh, `datagrams` flat | Check the approved exporter interface, address, port and routing to the configured bind. A running receiver can hear nothing. |
| `datagrams_refused` rising or `records` flat | Inspect `last_error`, exporter allowlist, protocol, `templates_installed` and `templates_refreshed`. Wait through a template refresh. Count decoded records separately from `alerts_written`. Routine traffic can yield zero alerts. |
| `suspected_missing`, `sequence_uncertain`, `socket_drops` or `queue_drops` growing | Note the observation window, exporter restarts and sampling. Check `socket_drops_status` before treating a zero as measured. Compare `output_failures` with free space. Preserve the frozen collector limits. |
| CEF received but no projected events | In the feeds service's private `health.json` compare `udp.datagrams`, `udp.accepted`, `udp.source_not_allowed` and `udp.rate_limited`, then `udp.events_written`. Check sender format and output errors. Review `receiver_health_errors`. |
| Manager shows `quiet`, `stale` or `waiting_for_file` | Compare `feeds.<name>` with the receiver's own time and counters, path, ownership and rotation. A current `receiver-health.json` can distinguish quiet input from a dead exporter. Verify the DNS snapshot's own freshness independently. Never feed arbitrary raw logs into a projected event file. |

**Recovery check.** Follow an ordinary authorized event through the relevant stages. Record the first advancing counter, the first downstream reading and the time between them. A fresh process timestamp alone proves no delivery.

## Black Box

Start with the read-only view. Use the manager's enrolled device ID, not its display name. Check `received_ms` before trusting a row. It reflects the last report stored by the manager.

```sh
spudd --site "$SITE" blackbox-storage --state "$STATE" --json
```

| State or symptom | Immediate action |
| --- | --- |
| No row or old report | Check delivery and the sensor's local `[blackbox]` configuration. Without the table there is no recorder. Check `enabled` and `allow_pull` separately. Pulls default off. |
| `recording` | Track `used_mib`, `cap_mib`, `fill_percent`, `segments`, `newest_ms` and `box_epoch`. Compare growth over the same epoch. |
| `clear_wanted` | The reporting threshold defaults to 80% of the 5 GiB cap. Preserve the incident window now. Estimate remaining time from the observed growth rate and schedule a capacity review. This warning grants no deletion authority. |
| `full_waiting` | Check `cause` for bytes or segments. Default `on_full = "keep_oldest"` preserves earlier evidence, counts new routine losses as `dropped_full` and continues alerts and health. Record when the gap started. Additional disk alone cannot lift a configured cap or segment limit. |
| `paused_free_space` | Check free blocks and inodes on the **sensor** volume. The effective floor is the smaller of the configured minimum (default 2 GiB) and 10% of the filesystem, with a 256 MiB minimum. Make safe space available outside evidence or expand the volume with approval. |
| `overwrite_oldest` already configured | This local opt-in can replace sealed history and records overwrites in the chain. Pull urgently and document lost coverage. Do not switch modes to resolve an incident. |

### Preserve an incident window

These operations **write manager state and queue a request**. Use them only with case authorization. Check `held`, `pending_pull`, the device's permitted sources and the configured pull inbox. Replace the example source list with the smallest allowed set before submitting. Leave existing holds in force. Use one bounded request per sensor at a time. Set `FROM_MS` and `TO_MS` to UTC Unix **milliseconds** around the event, `CASE_ID` to a case label and `DEVICE` to the canonical 64-character lowercase hex ID.

```sh
spudd pull-blackbox --state "$STATE" --inbox "$INBOX" \
  --device "$DEVICE" --case-id "$CASE_ID" --from-ms "$FROM_MS" \
  --to-ms "$TO_MS" --sources net,audit,journal,fim \
  --max-records 1024 --max-bytes 2097152 --ttl-seconds 1800
```

Limit `--sources` to relevant allowed classes. Confirm the pull-capable connection, gateway enrollment and manual result handling described in [Preserve evidence](INCIDENT-RUNBOOKS-16-SCENARIOS.md#preserve-evidence). Sensor defaults allow a two-hour window, 2048 records, 4 MiB and four pulls per hour **when pulls are enabled**. The example uses tighter transfer caps. Save the request ID privately. Check the returned data, bounds, gaps, sequence and chain against manager-held checkpoints. Preserve the original and its digest under independent custody. A pending ticket, an expired request or a truncated response cannot prove complete coverage.

For a separate authorized spot check, the audit command takes **`--pull-inbox`**. Do not queue it on top of the incident pull.

```sh
spudd --site "$SITE" blackbox-audit --state "$STATE" \
  --pull-inbox "$INBOX" --device "$DEVICE" --window-seconds 1800
```

Read `last_audit_status`, `last_audit_ms` and `last_audit_findings` back from storage. Compare the time and device to this request. Zero findings without a completed audit is inconclusive.

**Clearing is blocked.** In this build the production proof check is false. `clear-blackbox` refuses with `clear_unavailable_unproven` when it reaches that check. A successful pull cannot change this. Never remove segments or edit the manifest. For a byte cap, arrange a reviewed increase within the supported maximum of 10 GiB if feasible. For an exhausted segment limit or a box already at its maximum, retain it and escalate for a supported preservation and recovery plan. Leave coverage degraded until recording resumes. Verify a new report, a new record and intact prior evidence. Note that missing records cannot be recovered by resuming writes.

## SQLite

**Protect the only good copy first.** Different stores use different journal modes. The live backup coordinates the queue, archive and catalogue with a bounded read. Forcing every database into WAL mode changes the consistency assumptions.

1. Record the exact failure, store name and UTC interval. Check free space, inodes, the service account and the start of overlapping backup or maintenance jobs. Use file metadata only on the live system. Set `DB` to the affected database's absolute path.

   ```sh
   df -h "$STATE"
   df -i "$STATE"
   for file in "$DB" "$DB-wal" "$DB-shm" "$DB-journal"; do
       if test -e "$file"; then stat -c '%a %U %G %s %y %n' -- "$file"; fi
   done
   ```

2. A companion file can be normal. Never unlink, truncate, move or copy it away from a live database. The store reserves database and companion identities while connections exist. Raw file opens inside the writer can invalidate process locks. Leave the supported openers and locking behavior intact. See [SQLite locking hazards](https://sqlite.org/howtocorrupt.html) and [write-ahead logging](https://www.sqlite.org/wal.html).
3. `backup_busy` means the backup could not finish a bounded step. Let the writer progress. Check whether an overlapping job ended and whether `store_waits`, `paused_polls` and `last_upkeep_error` stabilize. The `backup-live` defaults are 2000 ms to acquire the read, 1000 ms maximum hold and three hold attempts. Keep the previous verified snapshot. Retry the approved backup in a quieter period after the cause is known.
4. If a structural issue remains plausible, use an **isolated restored copy** from the [restore drill](#restore-drill). Set `RESTORED_DB` to one known restored file. The [SQLite CLI](https://sqlite.org/cli.html) can report the existing journal mode and run a [quick structural check](https://sqlite.org/pragma.html#pragma_quick_check).

   ```sh
   sqlite3 -readonly "$RESTORED_DB" 'PRAGMA journal_mode; PRAGMA quick_check;'
   ```

5. Expect a mode followed by `ok`. A quick check cannot establish application consistency. For any error, preserve the snapshot and failure output, isolate the affected copy and escalate. Do not run repair, checkpoint, vacuum or mode-changing commands against live evidence. Verify normal writes and a new consistent backup before closing a contention incident.

## Provider sign-in

These flows authorize model access only. They confer no response authority. Keep sign-in data in the trusted console and provider UI. Verify the intended provider and account independently, especially if a sign-in request was unexpected.

1. **Check which UI is active.** In the console configuration, external access requires `allow_external_models`, `oauth_providers_file` and `model_keys_dir`. Provider Studio on **AI & Models** additionally requires `allow_provider_studio`. Respect a disabled integration. The basic sign-in bridge offers device flow only. `oauth_browser_flow_not_offered` there is expected for a browser provider.
2. **Check the provider.** Match its ID, flow, approved endpoints, verification hosts and registered client ID where required. `oauth_not_configured` can mean the operator's provider application is missing. Never place a client secret in the providers TOML. Check trust roots, time and allowed outbound connectivity for `oauth_transport_failed` or `oauth_needs_certificate_check`. Keep TLS checks enabled.
3. **PKCE in Provider Studio.** Initiate one attempt for that provider. Complete it in the same browser context. In paste mode the loopback return page need not load. Copy the **entire returned address** only into the initiating console's return field. It must have the exact expected callback and a single `code` and `state`. The attempt lasts 600 seconds. For `invalid_oauth_callback`, `oauth_state_mismatch` or `oauth_session_expired`, abandon that attempt, check the registered redirect and clock, then begin afresh. Never reuse an old address or send it to support.
4. **Device flow.** Open the displayed provider verification page only after checking its host. Enter the displayed user code there and check the requested scope. Let the console poll at the indicated interval. `authorization_pending` means wait. `slow_down` lengthens the interval. A transport failure backs off. A denial ends the request. Expiry is bounded by the provider, 1800 seconds and 200 polls. Start again only if the intended user still wants access.
5. **Verify separately.** Confirm the provider shows connected and the expected account is active. Check the private token store's permissions, `0700` directory and `0600` files, without inspecting token contents. `oauth_sign_in_changed` can mean another operation superseded the session. Recheck the current status before retrying. Confirm the intended reviewer profile and `review.state` separately. Do not send a case to a provider just to check login.

## Notifications

Start at the case and work toward the phone. A successful publisher response and a verified handset receipt are different observations.

1. **Was publication enabled?** Check `publication`, `publication_role`, `notifications.by_state` and the change in `notifications.sent`, `failed` and `rate_limited` within one process lifetime. A failure may be an attempt still eligible for retry. `would_notify_batches_since_start` counts decisions. Preserve old failure counts and held rows.
2. **Was a delay expected?** Check `quiet_hours.source`, `enabled`, `held`, `release_at`, `passes_failed` and `last_error`. An authorized console window takes precedence over the notification file when `[console_changes] allow_quiet_hours` permits it. Without a window the feature is off. The following example is a section of the **notification TOML**, for 22:00 through 06:59 UTC.

   ```toml
   [quiet_hours]
   enabled = true
   start_utc_minute = 1320
   end_utc_minute = 420
   wake_on_high = true
   wake_on_critical = true
   ```

   Minutes run from 0 to 1439. Start is inclusive and end exclusive. Equal endpoints are invalid when enabled. High wakes by default. Critical, urgent system alerts and test notifications bypass the window. `wake_on_critical = false` is refused. A hold moves the next attempt to the end of the window and preserves the row and attempts. Verify publication on a subsequent pass. A critical message that failed to arrive needs immediate investigation.
3. **Check ntfy configuration privately.** Use an HTTPS base server without a path, credentials or query. Verify absolute `topic_file`, optional `token_file` and trusted `ca_bundle` paths, service-account access and certificate validity. Topics use 16–160 letters, digits, underscores or hyphens. Never put topics in public logs. `brief_host_labels` requires a private server. Connect and request timeouts default to 8000 and 18000 ms. The connect timeout must be 1000–8000 ms and the request timeout at least that long and at most 20000 ms.
4. **Only with explicit permission to send a real test**, use the stall checker's own private JSON configuration, including its `notify` and `state_file` fields. `WATCH_CONFIG` is that file. Do not substitute the notification TOML. The CLI still requires `--health`. Test mode skips reading the health record.

   ```sh
   spudd watch-health --health "$STATE/health.json" --config "$WATCH_CONFIG" --test-message
   ```

   A `watch_publication_failed` result calls for a check of connectivity, trust and publish access. Confirm the phone is subscribed to the intended server and topic, notifications are permitted and the message actually appears. This test bypasses the normal case and outbox path. Compare the next eligible real case with its own delivery record. If no receipt is available, mark phone delivery unverified.

## Restore drill

**Keep the source and the last known-good recovery point untouched.** A verification pass reads a snapshot. A restore drill writes sensitive data into a disposable target. Only perform a drill with approval, sufficient space and an isolated host or volume. See [backup sizing](HARDWARE-AND-SIZING.md).

1. For a live-manager snapshot, use the snapshot directory, with its referenced sealed parts available. The full check rereads the parts record by record.

   ```sh
   spudd verify-backup --snapshot "$SNAPSHOT" --full
   ```

2. For the offline drill, set `ARCHIVE` to an exported v1 bundle or received v1 snapshot directory. Obtain `EXPECTED_SHA256` independently from the backup job. Use the digest of the bundle file or the snapshot's `manifest.json`, respectively, as 64 lowercase hexadecimal digits. Do not generate the expected value from a suspect copy.
3. Set `DRILL_PARENT` to an existing, private `0700` directory outside the source and `EVIDENCE` to a new path in a separate private directory outside both source and target. The target must already exist empty when passed to the command. The following subshell creates it and propagates the drill's exit status.

   ```sh
   (
       umask 077
       target=$(mktemp -d "$DRILL_PARENT/restore.XXXXXXXX") || exit 2
       spudctl backup-restore-drill --source "$ARCHIVE" --target-dir "$target" \
         --expected-digest "$EXPECTED_SHA256" --output-evidence "$EVIDENCE" --json
   )
   ```

4. Exit `0` means the drill passed. Look for `status = passed`, `source_unchanged = true`, `archive_integrity = passed` and `restored_databases = passed`. Exit `3` means a failed drill. Exit `2` means no usable evaluation, including refusal or timeout. On `drill_archive_mismatch` preserve the failed result and investigate provenance before trying an independent point. Keep failure evidence too. By default the restored material is removed. Check for leftovers after interruption or `drill_teardown`. Use `--keep-restored` only for an approved investigation with controlled disposal.
5. A drill alone leaves custody unknown. Use a complete evidence file covering the actual targets, vaults, times, verification and independent custody for posture. Set the three age limits from local policy in seconds.

   ```sh
   spudctl backup-posture-check --input "$POSTURE" \
     --max-backup-age-secs "$BACKUP_AGE" --max-verify-age-secs "$VERIFY_AGE" \
     --max-restore-age-secs "$RESTORE_AGE" --json
   ```

   Exit `0` requires a current, restore-proven independent result. Exit `4` means the good point is only in a dependent trust domain, `3` otherwise unproven and `2` unevaluated. Record the recovery time, missing coverage, verification time and custody separately. Do not promote a restored copy over the active manager as part of a drill.

## Metrics

Use manager and receiver health files as the first source of operational truth. The optional `spud-notify` renderer emits Prometheus text from a **separate, strictly shaped snapshot**. This build does not expose a manager `/metrics` route through that renderer. Do not open a listener, send a whole manager health record to the renderer or attach customer labels to the series.

| Question | Example series from the renderer | Investigate when |
| --- | --- | --- |
| Are records waiting? | `defense_queue_events{state="pending"}` and `defense_queue_oldest_pending_age_seconds` | Count and age rise together while intake continues. Check service capacity and holds. |
| Is this a replay? | `defense_queue_events_total{result="accepted"}` and `defense_queue_events_total{result="duplicate"}` | Duplicate growth accompanies a restore or rotation. Reconcile IDs before inferring loss. |
| Is urgent capacity available? | `defense_queue_urgent_reserve_available`, `defense_urgent_source_backlog_bytes` and `defense_urgent_source_healthy` | Reserve approaches zero or urgent backlog rises. Prioritize the urgent path. |
| Is the input current? | `defense_source_last_success_timestamp_seconds` and `defense_collector_healthy` | UTC now minus last success exceeds the expected interval for a required source. |
| Is review falling behind? | `defense_model_requests_total`, `defense_model_failures_total` and `defense_model_latency_seconds` | Recent failures rise or latency approaches the actual call budget. Compare permit, model and queue health. |
| Did a message arrive? | `defense_notification_published_total`, `defense_notification_failed_total` and `defense_notification_phone_delivery_verified` | Publication fails or receipt is still unknown. Check the [delivery path](#notifications). |
| Is storage at risk? | `defense_storage_filesystem_free_bytes`, `defense_storage_free_reserve_bytes` and `defense_storage_retention_healthy` | Available space approaches reserve, or maintenance health fails. Preserve evidence and expand approved capacity. |

The seven recognized sections are `queue`, `source`, `urgent_source`, `collector`, `model`, `notification` and `storage`. Missing or null measurements are omitted. Booleans render as 1 or 0. Missing means unknown. Check `invalid_metric_fields` for unrecognized fields, especially batch counts under `notification`. Keep counts finite and nonnegative and boolean inputs typed as booleans.

**Example on-call decision.** If pending work rises from 12 to 42 in five minutes and the oldest item ages by five minutes, check the reader and consumer separately. If intake is current and `holding_batch` is true, examine capacity and storage first. If the process restarted between samples, establish a new counter baseline without deleting the old observations. Close the alert only when work drains, current evidence arrives and any missed interval is accounted for.

[Return to the field manual](README.md)
