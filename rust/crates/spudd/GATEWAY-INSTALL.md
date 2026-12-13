# Gateway: install contract

Start the gateway only after reviewing enrollment, the listening address, allowed networks and storage limits.

## What it is

`spudd gateway` is a different process from `spudd follow`. It accepts connections from enrolled sensors, stores what they deliver, and appends a private export another process can follow later. Follow still opens no socket.

A batch is acknowledged only after it is stored. When the store is full, acknowledgements stop and the sensors keep their spool. A stored record leaves the store only after its export line is durable, the export position is saved, and the consumer has acknowledged it (see Consumer below). Nothing is deleted on any other ground. The newest stored record always stays until a newer one arrives.

## What it needs

- A Linux host with systemd. The port must be above 1023, unless the installer grants the bind capability in a drop-in on purpose.
- The fixed account `spudguard-gateway`. Do not use `DynamicUser`: the state path would be a symbolic link, and the store refuses that.
- A config whose `state_dir` is not an offline-manager or live-shadow directory, owned by root and readable by the service account's group, not by the service account itself (see step 6).
- A registry directory the gateway can read but not write, for example `/etc/spudguard/gateway-registry` (root, 0755) with `private/` inside (root, 0700). Set `registry_dir` to it. `registry.json` (0644) is there; `audit.log` and `registry.lock` are in `private/`. The unit's `ProtectSystem=strict` keeps `/etc` read-only to the service, so a compromised gateway cannot rewrite its registry or its audit trail. Without `registry_dir` the registry lives in the gateway's own state directory, which the service can write: do not install that way.
- `IPAddressAllow=` for the sensors' networks. The unit denies every address until that drop-in exists.

## Install

1. `cargo build -p spudd --release --locked`. Record the binary's SHA-256.
2. Copy it to `/usr/local/libexec/spudguard/spudd`, root-owned, mode 0755. Check the hash on the host.
3. `useradd --system --no-create-home --shell /usr/sbin/nologin spudguard-gateway`.
4. Install `units/spudguard-gateway.service` to `/etc/systemd/system/`, root-owned, mode 0644. The gateway and the manager run from this one binary file: whenever it is replaced (an upgrade of the manager too), restart the gateway as well (`systemctl restart spudguard-gateway.service`), or it keeps running the old code. What a restart keeps, and what an upgrade can reset, is under "Restarts and upgrades".
5. Add a drop-in, for example `IPAddressAllow=192.0.2.0/24`, `IPAddressAllow=198.51.100.0/24`, or `IPAddressAllow=2001:db8::/32`.
6. Create `/etc/spudguard/gateway.toml` owned by root, group `spudguard-gateway`, mode 0640 (`install -o root -g spudguard-gateway -m 0640`), in a directory owned by root that group and others cannot write. Not owned by the account: the operator commands (`gateway-enroll`, `gateway-revoke`, `gateway-devices`) run as root and accept only a config owned by root or by the account running them, so a file owned by `spudguard-gateway` is refused. The gateway reads it through its group. Set `state_dir` (for example `/var/lib/spudguard-gateway`), `registry_dir` (for example `/etc/spudguard/gateway-registry`), `listen` (for example `192.0.2.10:8443`), and the CA, certificate, and key paths. There is no default address. Create the registry directory as above: `install -d -o root -g root -m 0755 /etc/spudguard/gateway-registry` and `install -d -o root -g root -m 0700 /etc/spudguard/gateway-registry/private`.
7. `systemctl daemon-reload`. Start it only after the owner has approved this host.
8. Enable it, so that it starts again after a reboot: `systemctl enable spudguard-gateway.service` (the unit is `WantedBy=multi-user.target`; enabling creates one symbolic link, `/etc/systemd/system/multi-user.target.wants/spudguard-gateway.service`). Until it is enabled a reboot leaves the gateway down and every sensor unable to deliver; nothing in these steps enables it for you. Check with `systemctl is-enabled spudguard-gateway.service`, which prints `enabled`. If a sensor watches `/etc/systemd/system`, announce the link first, so that it is decided as `announced`: `spudd announce-change --state DIR --asset ID --path /etc/systemd/system/multi-user.target.wants/spudguard-gateway.service --link-target /etc/systemd/system/spudguard-gateway.service --valid-seconds 300 --reason "enable the gateway at boot"`.

## Enroll

This gateway does not enroll anyone over the network. On the sensor host, create the device certificate, then write the request with `spud-agent enroll-request --config /etc/spud-agent/agent.toml --out /absolute/request.json --asset ASSET --detector-device HEX32 --enrollment HEX32 --boot HEX32 --target HEX32 --vantage HEX32 --source NAME=LEVEL ...` (offline; it reads the sensor's configuration and certificate, never the key, and refuses an existing output file). The request is JSON: schema `spudguard.gateway.enroll-request.v1`, the device id (sha256 of the certificate public key), `certificate_pem`, asset, epoch, generation, policy digest, detector, enrollment, boot, target, and vantage ids, and the source floors. Copy the request, not the private key, to the gateway host.

Two things the first install got wrong:

- **Enroll every source kind the device will ever send**, with one `--source` each. The gateway refuses a whole batch when one record in it has a kind the device was not enrolled for (`source_not_enrolled`), and the sensor sends `health`, `gap`, `quarantine`, `policy` and `canary` records on its own, beside the sources its policy collects (`journal`, `tail`, `audit`, `fim`, ...). A device enrolled only for its collected sources stalls at its first heartbeat and keeps resending that batch.
- **The policy digest is a label both sides must agree on**, not a hash either side recomputes from the sources. `enroll-request` copies it from the sensor's configuration; the gateway stores it, and refuses a handshake or a batch that presents any other value (`hello_identity_policy`, `data_identity_policy`). When the device's sources change, keep the digest exactly as it was enrolled. This document does not cover changing it on an enrolled device.

On the gateway host, as root (with `sudo`; the audit line records the real operator from the kernel login uid and `SUDO_UID`):

1. `spudd gateway-enroll --config /etc/spudguard/gateway.toml --request /absolute/request.json`
2. Read the printed device id, asset, epoch, generation, policy, and fingerprint. Nothing is written yet.
3. Run the same command with `--confirm` set to that exact device id. The request is refused (`enrollment_conflict`) if an active device already has the same asset or detector id. Commands take a lock, so two at once cannot lose an update.
4. On the sensor host, set the uplink to the same device id, epoch, and policy, the manager pin, the certificate and key, and the gateway address. This gateway does not return an enrollment file.
5. A running gateway loads the device within `reload_ms`, or at once on `SIGHUP`. The command waits briefly and prints `applied=yes` when the running gateway has loaded the change, `applied=no` otherwise.

## Revoke

`spudd gateway-revoke --config /etc/spudguard/gateway.toml --device DEVICE`. It prints `applied=yes` once the running gateway has applied it (within `reload_ms`), or `applied=no` if no gateway applied it in time. An open session then ends on its next frame and the next connection is refused. Stop that uplink on the sensor host. A revoked id is not enrolled again. If the registry file cannot be read, the running gateway accepts no device until it can (`registry_error` in health).

## Check

`spudd gateway-devices --config /etc/spudguard/gateway.toml` prints status, last contact, and waiting record counts. `health.json` (schema `spudguard.gateway.health.v2`) is rewritten at most every two seconds after a connection (every half second it checks whether anything changed), and on every maintenance pass, whatever failed. Its `work` object counts this process's own connections, TLS handshakes, sessions, acknowledged batches, store commits, file rewrites and syncs since it started (`spudd gateway` also prints them in one line when it stops); older builds wrote no `work`. Watch `maintenance_error`, `export_error` (`export_unacknowledged` means the export has stopped), `consumer_ack`, `registry_error`, `accept_errors`, `waiting_records`, `oldest_waiting_age`, `drained_records`, and `refused.store_full`/`source_limit`/`peer_reset`/`stream_corrupt`. `export.jsonl` gains one line per stored record.

An enrolled, active device that is refused is shown on its own, apart from strangers and probes:

- `devices_failing`: enrolled, active devices whose last session since this gateway process started was refused. Anything above 0 needs a look; it falls back to 0 when the device next succeeds, or when it is revoked.
- `failing_since_age`: seconds since the earliest of those runs of refusals began; `failing_code`: the code of the newest refusal among them.
- `enrolled_refused`: refused sessions of enrolled, active devices by code, always the same 29 keys (`unknown_peer`, `enrollment_binding_conflict`, `hello_cursor_conflict`, `wire_sequence_gap`, `manager_admission_full`, ..., and `other` for any code not listed). These sessions are also still counted in `refused` as before, most of them under `protocol`.
  On a reconnect following `manager_admission_full`, the authenticated device is offered smaller frames. The limit accounts for the per-device reserve and the row retained for the export cursor. The sensor retries its original sequence numbers. Ordinary sessions continue to use their negotiated limits.
- `detector_resets`: times the store was opened by a build whose detector could not read the saved detector state and started it blank (see "Restarts and upgrades"); `peers_restored`: enrolled devices given back to such a detector at their next connection.

## Sessions

A sensor offers protocol versions 1 and 2 in its HELLO; this gateway answers 2 when offered (a kept session), otherwise 1.

- **Version 2.** After HELLO_ACK the sensor sends batches one at a time for as long as its spool has any, each acknowledged only after it is stored, then GOAWAY `done`. The gateway ends a session with GOAWAY and a code before anything could go over a limit: `idle` when nothing arrives within the I/O deadline (the lesser of `handshake_ms` and `idle_ms`, also sent to the sensor in HELLO_ACK), `session_budget` before the next batch could exceed `max_frames`, `max_session_bytes` or `max_session_records`, `session_lifetime` an I/O deadline before `session_ms`, and `revoked` when a registry reload removed or changed the device: a waiting session re-checks its enrollment every 200 ms, so a revoked device is cut off within the reload interval plus 200 ms, and every batch is checked again before it is stored and before it is acknowledged. The first four are clean ends, counted under `accepted`; the sensor connects again when it has more. A batch not acknowledged when a session ends stays in the sensor's spool and is sent again with the same sequence numbers, which the store recognizes as a duplicate.
- **Version 1** (an older sensor): unchanged. HELLO, at most `max_frames` − 1 batches within the same budgets, then the connection closes; going over a budget is refused as before (`session_frame_budget`, `session_byte_budget`, `session_record_budget`, `session_deadline`).
- **A sensor of this build and an older gateway:** the older gateway answers 1, and the sensor sends at most four batches per connection and closes, as before.

Sensors of this build connect only when they have records: at once for a full batch (64), otherwise when the first record has waited `batch_wait_ms` (default 5 s; see the sensor unit). A quiet sensor therefore connects about once a minute (its heartbeat), not every few seconds.

A session slot is held only by a connection whose device has authenticated (pinned handshake done, device found in the registry). Handshakes in progress have places of their own and never use a slot: 8 open to any address, and `max_connections` more reserved for known sources, the addresses an enrolled, active device has authenticated from (at most 64 remembered, the least recent forgotten first, each forgotten after 24 hours without an authentication; kept in memory, so empty after a restart). A known source may use either kind of place; being known changes nothing else, and the limits for unauthenticated peers below still apply to it. A handshake that finds no place is dropped without counting a failure against its address, and counted as `handshake_capacity`; a known source refused because its address is blocked for failures is counted as `known_source_blocked`, which means something on a watched machine is hammering the gateway. Both counts are kept in memory and logged as one `gateway_preauth_refusals` line when either changes (they are not in `health.json`, whose reader in earlier builds refuses new keys; either name can appear as its `last_error`). When all `max_connections` slots are busy, up to 16 further authenticated connections wait at most one second for a slot before they are dropped (`refused.session_capacity`); that is crowding, and is not counted against the device or its address. Store work is done by one worker; a session waits for it at most one I/O deadline (`manager_busy` after that).

## Durability: what each sync protects

| Sync | When | Protects |
|---|---|---|
| Store commit (SQLite, rollback journal, `synchronous=FULL`: about three syncs) | each acknowledged batch, before the acknowledgement | an acknowledged batch survives a power cut |
| Store commit | a new device's first HELLO (a known device's HELLO writes nothing) | its enrollment binding |
| Export file fsync | once per export pass, after all its lines | a line is durable before the position says so |
| `export-position.json` (atomic rewrite: two syncs) | once per export pass | where the export continues |
| Store commit (drain) | a pass that finds acknowledged records | a record leaves the store only after its line is durable, the position saved and the consumer has acknowledged it |
| Directory fsyncs | export rotation | the rotated files' names |
| `health.json` (atomic rewrite) | at most every 2 s, and each pass | advisory only |
| `contacts.json`, `counters.json` (atomic rewrites) | full passes only (`health_ms`, an explicit pass, stop), and only when they changed | advisory only; contact times between full passes are kept in memory |

An export pass runs at most every 2 s when batches were stored or the consumer's acknowledgement changed (one `stat` every half second), every half second while the store or one device's share of it is at least half full, and at every full pass. It writes up to 256 lines, then syncs once and saves the position once (before, each line was synced and the position rewritten per record). After a crash, lines past the saved position are kept only if they are exactly the stored rows that follow it, checked against digests of the file's last 257 lines taken when it is opened; anything else stops the export with `export_conflict` and nothing leaves the store.

Every store transaction checks the detection checkpoint's revision and digest. The full readback of every stored record, evidence row and finding runs when `PRAGMA data_version` shows another connection has written the store since this one last read it back (so a change by any other writer is still refused at the next transaction), and after a readback that failed. Before, it ran in every HELLO, commit, duplicate and drain, and was most of the gateway's processor time per batch.

## Restarts and upgrades

A restart (`systemctl restart`, a reboot of the host) keeps everything: enrolled devices, each device's sequence, the export position, what the consumer has acknowledged and what has drained. A sensor resumes where it stopped, and a record it sends again, stored or among its device's newest 1,024 drained ones, is a duplicate (one from further back is refused, see Consumer).

The gateway runs from the manager's binary file, so a manager upgrade is also a gateway upgrade once the gateway restarts. When the new build's detector code differs, it cannot read the detector state the old build saved and starts the detector blank (`detector_resets` rises by one). Builds before this fix then refused every enrolled device on every connection with `unknown_peer` (counted only as `refused.protocol`), because the blank detector no longer knew the device while the store still held its enrollment; a device cannot be enrolled a second time, so nothing the operator could do from the registry helped. Since the fix, the device's first connection after such an upgrade gives the detector its stream back when its stored enrollment binding matches the registry byte for byte (`peers_restored` rises), and delivery continues at the next sequence. A device that is not enrolled, is revoked, presents another certificate, or whose epoch, policy or any other bound field differs is still refused exactly as before. The detector's own liveness view of that device starts again from the upgrade, so it notes the earlier sequences as a gap it never saw; the store's cursor and tombstones, not the detector, decide what is new.

Going back to the build before tombstones were pruned (checked by swapping the binary) is safe: it opens a pruned store, every check of an open and of the full readback passes, and it keeps storing and draining. It keeps every new tombstone again, so the table grows again (about 275 bytes a drained record) until a pruning build runs and brings it back to the windows, and it refuses a resend from before the window as `wire_sequence_gap` instead of `wire_replay_beyond_window`; neither build acknowledges one.

A gateway that a faulty build left in that state recovers by itself: start the fixed build on the same state directory, unchanged. The sensors keep their spool while refused and deliver it at their next attempt (within their retry interval, 60 seconds by default). No repair, no re-enrollment, no change to the store. Check afterwards that `peers_restored` equals the number of devices that had been refused, `devices_failing` is 0, and `batches_stored` rises again.

## Consumer

The consumer is the manager's sensor input (`[feeds.agents]`, see SHADOW-INSTALL.md). It reads `export.jsonl`, then `export.jsonl.1` and older, each a sequence of complete lines `{"device","epoch","sequence","source","record"}`, each record at most once, per device in sequence order. When it has durably taken lines it writes `consumer-ack.json` atomically (a temporary file in the same directory, fsync, rename), at most 64 KiB. Without a `[consumer]` section (below) the export and the acknowledgement both live in the state directory, and the acknowledgement must be owned by the gateway account, mode 0600: that only works when both run as one account, which an install must not do. The format:

```json
{"schema":"spudguard.gateway.consumer-ack.v1","devices":[{"device":"<64 lowercase hex>","epoch":1,"through":42}]}
```

`through` means every line of that device and epoch with a sequence at or below it has been taken. Devices are unique and sorted; values never go down (a file that goes down is refused, `consumer_ack_regressed`). The gateway never writes this file. Until it exists, nothing leaves the store and no export file is deleted: after `export_keep` full rotated files the export stops with `export_unacknowledged`, the store fills, and acknowledgements stop.

### Consumer in another account

The manager runs as `spudguard-shadow`, the gateway as `spudguard-gateway`, on the same host. Neither may write the other's state, and neither state directory changes (both stay 0700). Two exchange directories, each written by one side only:

| Directory | Owner | Group | Mode | Holds | The other side |
|---|---|---|---|---|---|
| `/var/lib/spudguard-gateway-export` | `spudguard-gateway` | `spudguard-shadow` | 2750 | `export.jsonl`, `export.jsonl.1`.., mode 0640 | reads |
| `/var/lib/spudguard-shadow-ack` | `spudguard-shadow` | `spudguard-gateway` | 2750 | `consumer-ack.json`, mode 0640 | reads |

The set-group-id bit gives each new file the directory's group, so neither account joins the other's group. The export position, store and everything else stay in the gateway's state directory.

What the gateway checks, and the one rule that differs: it still never writes the acknowledgement and parses it exactly as before (size, strict JSON, sorted unique devices, never lower). It accepts it only when the file is a regular file with one link, owned by the configured `uid`, with no execute bits and not writable by group or others, read without following a symbolic link and re-checked after opening, in a directory owned by that `uid` (or root) that group and others cannot write. In the single-account layout it required its own account and mode 0600; here it requires the consumer's account instead, because only that account can produce the file. The trust is the same as before: whoever writes the acknowledgement decides what may leave the store, and that is the consumer and no one else. Its own export files must be mode 0640 in its own 0750 or 2750 export directory holding nothing but export files; anything else is refused at start, before anything is written.

The installer, as root:

1. `install -d -o spudguard-gateway -g spudguard-shadow -m 2750 /var/lib/spudguard-gateway-export`
2. `install -d -o spudguard-shadow -g spudguard-gateway -m 2750 /var/lib/spudguard-shadow-ack`
3. In `/etc/spudguard/gateway.toml`, at the end:
   ```toml
   [consumer]
   export_dir = "/var/lib/spudguard-gateway-export"
   ack_file = "/var/lib/spudguard-shadow-ack/consumer-ack.json"
   uid = 990   # the output of: id -u spudguard-shadow
   ```
   `uid` 0, an `export_dir` or `ack_file` inside `state_dir`, or an `ack_file` inside `export_dir` are refused.
4. A gateway drop-in: `ReadWritePaths=/var/lib/spudguard-gateway-export`. The unit's `ProtectSystem=strict` keeps every other path read-only to it.
5. A manager drop-in: `ReadWritePaths=/var/lib/spudguard-shadow-ack`, and `[feeds.agents]` in its site file (SHADOW-INSTALL.md).
6. Check: `stat -c '%U %G %a' /var/lib/spudguard-gateway-export /var/lib/spudguard-shadow-ack` prints `spudguard-gateway spudguard-shadow 2750` and `spudguard-shadow spudguard-gateway 2750`; after the first records, the files in them are mode 0640 and the gateway's `consumer_ack` reads `ok`.

Tests run both sides as one account with the same configuration (`uid` set to that account), so they check every rule except the ownership itself; the directories above are the installer's part. Set this up before the gateway first starts. A gateway that has already exported into its state directory keeps those lines there, where the manager does not look, so the records behind them would never be acknowledged.

Records that have left the store keep a small tombstone (device, epoch, sequence, digest, event id) for the newest 1,024 sequences of each device that have left. Inside that window a record sent again is judged as if it were still stored: the same body gets the same duplicate acknowledgement, a changed body is refused (`wire_replay_conflict`), and an event id used again is refused. Older tombstones, and every tombstone of an older epoch of the device, are deleted by the drain that makes them old, in the same transaction, at most 20,000 in one drain: a store from a build before this one, which kept every tombstone, is brought down to the windows over a few drains (seven for 130,000 tombstones). Freed pages are used again; the file does not shrink.

A batch with a record at or below its device's last drained sequence whose tombstone is gone cannot be checked any more and is refused (`wire_replay_beyond_window`), never acknowledged as a duplicate: a sensor whose state went back in time (a machine restored from a snapshot) sends new, different records under old sequence numbers, and acknowledging them would lose them silently. The current sensor never sends that far back, because its HELLO moves its spool past everything stored; such a device keeps being refused until someone looks at it. It shows as failing in `health.json` (`devices_failing`, `failing_code` `other`, `enrolled_refused.other`, because the readers of `health.json` in earlier builds accept only a fixed list of codes), with the code itself as `last_error` and in the `gateway_refused` log line. An event id last used before the window is no longer recognised: the record is stored as new.

Tombstones count toward `max_store_bytes`, about 275 bytes each with their indexes: at most about 280 KiB a device, about 18 MiB for 64 devices. Each drain that deletes tombstones logs one `gateway_tombstones_pruned` line at info level, with `removed`, `window` (1024), and `capped=true` when it reached 20,000 and left older ones for the next drains. The unit as shipped logs errors only; a drop-in with `Environment=RUST_LOG=info` shows these lines and the `gateway_refused` warnings. To see that the table is bounded without logs: `store_bytes` in health stops growing once each device has had 1,024 records drained, and `SELECT count(*) FROM manager_wire_drained` in `gateway-store/gateway-queue.sqlite` stays at or below 1,024 per device.

## Remove

If it was started, `systemctl disable --now spudguard-gateway.service` (`disable` removes the boot link; `systemctl is-enabled` then prints `disabled`). Then remove the unit, the drop-in, the account, the config, and the state directory. Copy `export.jsonl` first if the records are still needed. Removing the state directory deletes them.

## Limits

At most 4 sessions, held only by authenticated devices (16 more authenticated connections may wait one second for a slot; handshakes in progress have 8 places open to any address and 4 reserved for known sources), one per device, 64 devices, and 1000 records waiting (shared: every active device is guaranteed a share, a quarter of the 900 ordinary places divided among the active devices, at least 16 and never more than an equal part; a device past its share may borrow only what leaves every other device's unused share free, each of its sources may hold a share of what its device may hold (one source alone all of it, two bursting sources half each; a source that has a few records waiting is kept eight places), and `max_records_per_device`, if set, is a ceiling of its own; when there is no room the batch is refused and the sensor sends it again). An unauthenticated peer has `preauth_ms` (default 2 s) to authenticate, one connection per address at a time (`max_preauth_per_source`), and after `max_preauth_failures` failures in 10 seconds its address is refused for 10 seconds; such connections never cause store work and never hold a session slot. When the table of addresses is full, the least recently seen one with no open connection is forgotten, blocked or not, so a table full of blocked addresses never refuses a new one. A device's health records are held to its share like its other records (at most the larger of its guaranteed share and an equal part of the 100 health places), so one device cannot fill the store before the others have used their guaranteed room. Handshake and idle share one deadline: the lesser of the two. The export rotates and deletes a rotated file only after the consumer has acknowledged every line in it; otherwise it stops and says so. No peer can enroll itself. Tombstones of drained records: the newest 1,024 sequences of each device, at most 20,000 deleted in one drain (see Consumer). `max_frames` defaults to 64 (was 8): a version-2 session ends at the budget with GOAWAY, and version-1 sensors send at most five frames anyway.

Measure delivery and queue growth under a representative workload before choosing a fleet size. See [the measurement procedure](../spud-agent/MEASUREMENTS.md) and `tests/perf_harness.rs`. Configured limits alone cannot establish capacity.
