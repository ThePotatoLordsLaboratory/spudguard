# spud-flowd: the SpudGuard flow collector
## What it is
`spud-flowd` receives IPFIX (RFC 7011) and NetFlow v9 (RFC 3954) datagrams from one or more routers
or switches, keeps per-exporter templates, counts sequence loss, writes one JSON line per flow record
(optional) and one per detector alert, and rewrites a small JSON health file. It replaces GoFlow2 and
the Python flow detector for one install. It never blocks traffic and sends nothing anywhere. Optional
detector-state and record-rotation limits keep disk use bounded.
## What it needs

- A fixed service account (`spud-flow`), the unit `spud-flowd.service`, and the binary at
  `/usr/local/libexec/spudguard/spud-flowd`.
- `/etc/spud-flow/flowd.json`, a JSON file read at start (`--check` validates it). Example:
  `{"flow":{"bind":"192.0.2.10:2055","allowed_exporters":["192.0.2.10/32"],"listener_id":1},`
  `"site":{"network":[{"cidr":"192.0.2.0/24","name":"LAN","untrusted":true}],"admins":[]},`
  `"alerts":"/var/lib/spud-flow/alerts.jsonl","records":"/var/lib/spud-flow/records.jsonl",`
  `"health":"/var/lib/spud-flow/health.json","health_interval_secs":30,`
  `"state":"/var/lib/spud-flow/detector-state.json","state_interval_secs":300,`
  `"state_max_age_secs":604800,"max_record_file_bytes":67108864,"keep_rotated_files":4}`
  `bind` is required; the exporter allowlist is empty by default and then rejects everything.
- `site.gateway_addresses` (optional): the gateway's own addresses, exact, for example
  `"gateway_addresses":["192.0.2.1","2001:db8::1"]`. Flows from exactly these source addresses are not
  checked by the flow rules (the gateway forwards and answers for everyone). Without it, there is no
  named-gateway exclusion. Sources outside the configured site networks are also excluded from the rules. An address is never taken for the gateway by its form: an older detector skipped every
  internal address ending in `.1`, which left any host on such an address unwatched. Up to 256
  addresses, written the canonical way (`192.0.2.1`, not `192.0.2.01`); a bad or repeated one is
  refused with `invalid_ip` or `duplicate_address`. **Upgrading:** name the gateway here, or its own
  traffic (DNS, NTP, updates) will now be checked like any host's.
- A private directory: `/var/lib/spud-flow`, `0700`, owned by `spud-flow` (the unit's `StateDirectory`
  creates it). Outputs are created `0600` (the alert file may instead go to a group-readable
  directory, below); symlinks are refused. The optional `state` file holds
  learned device addresses (MACs and admin paths); it is owner-only and must not appear in logs or
  health. Alerts are never rotated (they are evidence). The `records` file rotates when
  `max_record_file_bytes` would be exceeded.
## How to install

    install -d -m 0755 /usr/local/libexec/spudguard /usr/local/share/doc/spudguard
    install -m 0755 spud-flowd /usr/local/libexec/spudguard/spud-flowd
    install -m 0644 spud-flowd.service /etc/systemd/system/spud-flowd.service
    install -m 0644 FLOWD-INSTALL.md /usr/local/share/doc/spudguard/FLOWD-INSTALL.md
    useradd --system --home /var/lib/spud-flow --shell /usr/sbin/nologin spud-flow
    install -d -m 0750 -o root -g spud-flow /etc/spud-flow
    install -m 0640 -o root -g spud-flow flowd.json /etc/spud-flow/flowd.json   # the service reads it, only root changes it
    install -d -m 0755 /etc/systemd/system/spud-flowd.service.d
    # the network owner fills in the exporter: exporter.conf -> [Service] / IPAddressAllow=192.0.2.10
    systemctl daemon-reload && systemd-analyze verify /etc/systemd/system/spud-flowd.service
    spud-flowd --config /etc/spud-flow/flowd.json --check     # prints config_ok
    systemctl start spud-flowd

The unit has no `[Install]` section: nothing enables it. Enabling it is a separate decision.
## Conversation summary and door table

Keep these settings absent until the collector profile is qualified on the deployment host. To
prepare a configuration for `--check`, give the summary and door state their own private output
directory. Use a stable, collector-owned `0700` directory that holds none of the required alert,
record, detector-state or health outputs. Use dedicated names and keep their rotations, quarantine
copies and temporary names reserved for the collector. Avoid moving these directories or replacing
their entries while the collector runs.

A configuration can name `conversation_summary.path` and `doors.state` in that directory. Leave
`doors.alert_file` unset until the manager understands the door alert format.

Before switching on either output, mount a small dedicated filesystem for the optional files.
Use a separate filesystem from every required output. Compare the device IDs printed by
`stat -c '%d %n' DIRECTORY` for the optional directory and each required output directory.
A bind mount of the same filesystem keeps its device ID. `--check` refuses a shared device,
and the collector leaves that output off while the required outputs continue. The optional
writer has five seconds to finish startup. Compare free space on its filesystem with
`optional_disk_bound_bytes` from `--check`, leaving room for filesystem overhead. The default
ceiling is 256 MiB and `optional_disk_ceiling_bytes` overrides it. Two filesystems on one
physical device can still contend for I/O. Measure that latency during the supervised trial.

`--check` also prints the optional memory estimate. A configuration above 24,000,000 estimated bytes
is refused. That estimate is not a measurement of process RSS. Qualify with the required files
active and assess actual RSS, CPU and loss before changing the service.

Use the matching daily-report reader before enabling a writer that emits version 3 slot
trailers. The reader retains checked traffic from historical version 2 slots as partial.
It certifies a clean version 3 slot only after the next checked trailer from the same writer
confirms that its clock-amendment window closed and carries successful kernel-drop poll
bounds covering the entire slot. Historical version 3 witnesses without these bounds retain
their checked counts as partial. An unknown poll freezes the last supported endpoint. A
later good poll starts a fresh baseline after the gap. A counter decrease or an overdue poll
also breaks continuity. A later positive change marks the interval since the last successful
reading, including retained slots already written. The closing witness for the last slot of
a UTC day can be in the next day's file. Missing files or witnesses leave coverage unknown
or partial as reported.

The initial required health record precedes optional writer startup. During summary rotation,
`conversation_summary.state` is `rotating` while the writer reopens the active file.
On shutdown the required record is written with `stopping` before the optional drain. If both
the terminal health refresh and its rollback fail, the process reports
`health_refresh_recovery_uncertain`. The private health directory then contains an owner-only
`.spud-flow-stopped-*` file with the first final record. Retain it with the canonical health
record for reconciliation.

## A manager on the same host (optional)

The manager (`spudd`, another account) reads `alerts.jsonl` through `[feeds.flow]`. It cannot read
the private directory, so give the alert file its own directory that the manager's group may read,
as `spud-feedsd` does. Nothing changes until `flowd.json` names it. Replace `MANAGER_GROUP` with
the manager account's group; this service never chooses, creates or looks up that group.

    install -d -m 2750 -o spud-flow -g MANAGER_GROUP /var/lib/spud-flow-out
    # flowd.json: "shared_output_dir":"/var/lib/spud-flow-out",
    #             "alerts":"/var/lib/spud-flow-out/alerts.jsonl"
    # shared-output.conf -> [Service] / ReadWritePaths=/var/lib/spud-flow-out
    install -m 0644 shared-output.conf /etc/systemd/system/spud-flowd.service.d/shared-output.conf
    systemctl daemon-reload
    sudo -u spud-flow /usr/local/libexec/spudguard/spud-flowd --config /etc/spud-flow/flowd.json --check
    # prints shared_output_dir path=... owner_uid=... group_gid=... mode=2750, then config_ok

Then in the manager's site file: `[feeds.flow]` with `path = "/var/lib/spud-flow-out/alerts.jsonl"`.

- **Rules.** The directory must exist, not be a symbolic link, be owned by `spud-flow`, have mode
  exactly `2750` and not be (or be inside) the directory of `health`, `records` or `state`;
  `alerts` must be directly in it, and those three may not be. The alert file is created `0640`
  (whatever the umask) and gets the directory's group from the set-group-id bit; an existing one
  must be `0640`, single-link, owned by `spud-flow`, with the directory's group. The service and
  `--check` refuse anything else with one code: `shared_output_dir_missing`, `_symlink`,
  `_not_directory`, `_wrong_owner`, `_group_writable` (group or others may write), `_mode`,
  `_inside_state_dir`, `_invalid` (relative, `/` or `..`), `alerts_not_in_shared_output_dir`,
  `private_file_in_shared_output_dir`, `shared_output_file_group_writable`, `_mode`,
  `_wrong_group`, `_wrong_owner`, `_unsafe` (symbolic link, hard link, not a regular file).
- **Only the alerts move.** `records.jsonl` (six-field detector projection, read by no manager input), the health
  file and the detector state stay owner-only. Alerts are never rotated, so the manager's follower
  keeps one file.
- **Switching.** The old `/var/lib/spud-flow/alerts.jsonl` stays where it is and is no longer
  written; the manager starts the new path from its beginning.
- **Removing.** Drop the two keys, the drop-in and `/var/lib/spud-flow-out`.

## Looking up one gateway IPS case in retained flows

Use `spud-flow-case` locally with one normalized TCP or UDP class-200 detection from an authenticated
manager case and one operator-selected extent of a retained gateway record file. Obtain the expected
SHA-256 of the exact incident file bytes independently through that case's trusted custody record.
The normalized event ID is checked as well. The operator binds the records file and extent to the
intended gateway collector through its private custody record. The command checks bytes and local
file permissions. Authentication of the case source and provenance of that extent belong to the
case operator. Use private, stable copies made available through the existing authorized route.

    spud-flow-case --incident /private/case/incident.json --incident-sha256 EXPECTED_SHA256 \
      --records /private/case/records.jsonl --offset 0 --bytes 262144

The absolute paths select single regular, owner-readable, owner-only files owned by the invoking UID.
Path components must be free of symlinks, and each input must have one hard link. The byte offset is
required. The length defaults to 256 KiB and has a 1 MiB ceiling, plus one preceding delimiter byte
for alignment. At most 8,192 whole rows are examined. Rows over 8 KiB, malformed rows and boundary
fragments supply no matches. The report counts unreadable rows and marks fragments, excluded file
ranges and the row cap. A short read or an observed file change stops the lookup.

Without `--network-summary` the JSON result contains counts only. `in_alert_direction` and `in_reverse_direction` compare both
addresses, transport and every available port in the corresponding order. An ambiguous direction
has its own count. A reverse record can be an ordinary reply. For the service's six-field rows,
only the destination port was retained. Their time and sampling are unknown. For the full
projection, receipt-second buckets within 60 seconds on either side of the gateway receiver's
observation are counted separately from otherwise compatible rows outside that window. Export
delay and collector clock differences affect that comparison. A zero or absent port is unknown.
File timestamps and byte offsets provide no per-row time.

`compatible_rows` counts observations across the two directions and the ambiguous bucket. A zero
means that this read found none. Capture gaps, retention, sampling and unobserved paths can all
hide traffic. Sampling counters describe the rate reported for compatible rows, with explicit
unknowns. Record counts are never expanded. Neither a compatible tuple nor a reply establishes a
session, receipt of the alerted packet, initiation or an attack. The reader makes no change to
the collector, the case or its decision.

Add `--network-summary /private/case/2026-12-09.json` to also read one daily network summary (owner-only,
at most 8 MiB; the operator picks the day and answers for where the copy came from). The report then
has a `lateral_sweeps` member: for the alert's source and destination, whether that summary lists an
established device that reached unusually many new inside addresses (`internal_peer_fanout`), several
new management services (`management_port_sweep`), or both in one hour
(`internal_sweep_on_management_ports`). It names no address: an endpoint is `alert_source` or
`alert_destination`, and hours are counted from the event's hour (negative is earlier). At most six
findings, `low` or `medium`, always `authority: none` and `basis: unauthenticated_network_flow`.
`none_listed` never means there was no sweep: devices of one subnet, slow sweeps and devices still
learning are not listed, and `event_in_summary_period: false` means the summary is of another day. A
summary written before these reasons existed, or without device profiles, is read and says so.

## What the daily summary prints

The daily document fits the case reader and console limit of 8 MiB, including
its final newline. If it would exceed that limit, the writer returns
`network_summary_too_large` before replacing the document or saving profile
state. A shorter period or a smaller `--top` can reduce the output.

`spud-network-summary` prints one `network_summary_written ...` line and, with
`--device-profiles-state`, one `device_profiles_saved ...` line: counts only. A daily producer may
accept those lines and no other, so a day with inside sweeps prints the same ones; the sweeps are
in the document, under `lateral_sweeps`. Add `--print-lateral-sweeps` to also print one
`lateral_sweeps ...` line on such a day: the devices by pattern, the highest severity, `basis` and
`authority`, and no address. Give it only to a producer that accepts a third line. It needs
`--device-profiles-state`, without which no sweep is looked for, and never changes the document.

## Taking over from an older detector

An install that replaces an older detector can start with what that one learned, instead of
learning again for an hour (devices) and a day (administration paths) and then raising "new device"
for every device the old one knew. The import is one-shot and opens no socket.

1. Stop the service (`systemctl stop spud-flowd`). It must not run while importing: a running
   service saves its own state over the file.
2. Put the older detector's state file (and, if wanted, its known-devices file from the network
   controller) where the service's account can read them, owned by it with mode `0600`; the reader
   refuses links and files others can read. Make sure `state` is set in the configuration and that
   no state file exists yet (move an old one away; the import never overwrites).
3. Run it as the service's account:

       sudo -u spud-flow /usr/local/libexec/spudguard/spud-flowd --config /etc/spud-flow/flowd.json \
         --import-state /var/lib/spud-flow/old-state.json [--import-known-macs /var/lib/spud-flow/known-macs.json]

   It prints one line of counts, for example
   `state_imported known_macs=115 admin_paths=0 device_learning_done=true admin_learning_done=true`;
   the two flags say whether each learning period is already over. Nothing from the files is
   printed. A refusal prints one fixed code on standard error, exits non-zero and writes nothing:
   `import_no_state_configured`, `import_state_exists`, `import_state_unreadable`,
   `import_state_oversized`, `import_state_invalid` (not the four members, wrong type, duplicate),
   `import_state_rejected` (bad MAC, bad address or a list over the cap), `import_known_*` (the
   same for the known-devices file, with `import_known_rejected` for a bad MAC),
   `import_over_cap` (the union of both lists is over 20,000), `import_start_in_future` (a learning
   start more than five minutes ahead), `state_write_failed`.
4. Start the service. `state_loaded` in the health file should say `loaded`; `rejected` means the
   file was refused and set aside as `.rejected.<unix time>`, `none` means no file was found.

The older file is read, never changed. MACs are stored lowercase with colons, the learning start
times are kept as they are, and the state file is written the way the running service writes it
(owner-only, atomic, with its digest) with the time of the import as its save time, so it is
accepted for `state_max_age_secs` from then.

## How to check it works

`systemctl status spud-flowd` should say `active (running)`, and the health file should be newer than
`health_interval_secs`. In `/var/lib/spud-flow/health.json`:

- `datagrams_accepted` rises and `seconds_since_last_accepted` stays small: the exporter is seen.
- `datagrams_refused` rising: the allowlist or the `IPAddressAllow=` drop-in is wrong.
- `suspected_missing`, `unresolved_units`, `socket_drops`: export loss on the path, not a bug.
- `socket_drops` counts datagrams the kernel dropped because the socket's receive buffer was full.
  The service reads its own socket's counter every 5 seconds from `/proc/self/net/udp` (or `udp6`),
  read-only and at most 2 MiB per look. `socket_drops_status` says `counted` when that worked and
  `unknown` when it did not (then `socket_drops` is not a proof of no loss). `socket_receive_queue_bytes`
  is what was waiting in the buffer at the last look. Each drop also marks every exporter's sequence
  as uncertain.
- `socket_receive_buffer_bytes` is the buffer the socket got: the kernel default
  `net.core.rmem_default`. The service cannot set its own buffer size (that needs code this project
  does not allow). If `socket_drops` rises, the host owner may raise `net.core.rmem_default`; that is a
  host-wide setting and a separate decision.
- `queue_drops` stays `0`: there is no queue inside the service in front of the parser.
- `detector.sampled_flows`: flows whose bytes the upload rule multiplied by the exporter's sampling
  rate. With a 1-in-N exporter the `large_upload` rule counts N times each flow's bytes (the flow's
  own scoped rate when the exporter states one, otherwise its general rate), so the 3 GiB per hour
  threshold means the same with and without sampling. Such an alert carries `sampling_rate`: the
  figure is an estimate. Records in `records.jsonl` are never scaled.
- `large_upload` counts each source's bytes in sixty one-minute slots (a sixtieth of the upload
  window each). `bytes_last_hour` is the sum of the slots the last hour touches, so a byte counts for
  at least one hour and at most one minute longer, never less. Memory per tracked source is fixed
  (about 0.5 KB, about 2.6 MB at the 4,096-source cap) however many flows the source makes; the same
  holds for the flows-without-a-byte-count evidence. If the clock steps forward by more than an hour
  the old bytes are gone; if it steps back, the bytes held stay counted and age from the new clock.
  When all 4,096 source places are in use, the sources with the smallest counts in the window are
  given up first (an eighth at a time, counted in `detector.evictions`), so a flood of new addresses
  cannot push out a large upload that is still being counted.
  (Builds before this change merged old samples into a newer one for a source with more than 4,096
  flows an hour, so its figure only grew and the alert repeated every hour.)
- `record_lines_dropped` should be `0` and `last_error` `null`; `stopped` is `true` only after a clean stop.
## The threat list

Optional. With `"intel":"/var/lib/spud-flow-intel/intel.json"` the detector also raises
`threat_intel_contact` when an internal address talks to a listed external address or to an address
inside a listed network. **This service never fetches anything itself**: a separate fetcher, under
its own account, writes the file; the service only reads it. Without `intel` nothing is read and
nothing changes.

The file is JSON, for example (documentation addresses):

    {"fetched_at": 1793580000,
     "ips": ["203.0.113.9", "2001:db8::9"],
     "networks": ["198.51.100.0/24", "2001:db8:ffff::/48"]}

`ips` and `networks` are lists of text (up to 200,000 and 50,000 are used); `fetched_at` is optional
(a Unix time, or an RFC 3339 date text). Any entry that is not an address or a network with its host
bits clear, a repeated key, or a file that is not JSON makes the whole file refused, and the lists
already in force stay.

Who may write it: any account, but the file must be a regular file (not a symbolic link) with one
link, not writable by group or others (mode `0644` or tighter), at most 32 MiB, and readable by the
service account; its folder must be a real folder not writable by group or others. Anything else is
refused with a fixed code (below). The usual setup is a folder owned by the fetcher account, mode
`0755`, and the file replaced by rename.

Settings, both optional and only valid with `intel`:

- `intel_reload_secs`: how often the service looks at the file again (default `600`, `60` to `86400`).
- `intel_max_age_secs`: the age after which health flags the list `stale` (default `259200`, three days;
  `3600` to `7776000`). A stale list stays in force; the flag is for whoever reads health.

The file is read at start. A missing or refused file at start is not fatal: the service runs with
empty lists and health says so. Then, every `intel_reload_secs`, the service reads it again between
datagrams, and loads it when its content changed. A file that is refused or does not parse never
empties the lists: the last good ones stay, `failures` goes up and `last_error` names the code.
`spud-flowd --config ... --check` validates the settings and, when the file is there, prints
`intel_file accepted` (or fails with the code); with no file yet it prints `intel_file absent`.
It prints nothing from the file.

In health, `intel` shows `configured`, `loaded`, `addresses` and `networks` in force, `fetched_at` (the
file's own), `loaded_at_unix`, `age_secs` (from `fetched_at`, or from the file's time when it states
none; see `age_basis`), `reloads`, `failures`, `last_error`, `stale`, and the two settings. Fixed codes
in `last_error`: `intel_missing`, `intel_dir_unsafe`, `intel_symlink`, `intel_not_regular`,
`intel_hard_linked`, `intel_mode_unsafe`, `intel_too_large`, `intel_unreadable`,
`intel_changed_while_reading`, and the loader's `intel_invalid`, `intel_bad_ip`, `intel_bad_network`,
`intel_host_bits_set`. A `loaded` of `false` with a `last_error` is a list that is not there. Health
also carries `detector` (known devices and administration paths, whether each learning period is still
running, evictions, alerts by type since start) and `network_pairs` (flows per pair of network names);
none of them holds an address, MAC or path. `detector.flows` counts every flow presented with a finite detector time,
before the external-source and named-gateway exclusions. Network pairs are counted at that same point. An
outside-to-inside exported record can be an ordinary reply. Its direction alone does not identify the initiator.

To read the exact split at the source filter, set the top-level `"health_rule_flow_counts": true` in
the configuration for a build that supports it. From its first health record, `detector.rule_flow_counts`
contains three process-lifetime counts. `reached_rules` counts inside-source records that continued past
the filter. `excluded_outside_site` counts sources outside all configured site networks. That first
check takes precedence for a named gateway outside those networks. `excluded_named_gateway` counts
the remaining configured gateway sources. The three sum to `detector.flows`. To measure an interval,
subtract two reads from the same running collector.

When the setting is absent or false, the object is omitted. Historical health without it has an
unknown split. A restart starts all three counters at zero. The counts describe the exported records
presented to this process. They cannot measure missing traffic, identify who initiated a conversation,
or tell how many records satisfied any particular rule.

## How to remove it

    systemctl stop spud-flowd; systemctl disable spud-flowd   # disable only if it was enabled
    rm /etc/systemd/system/spud-flowd.service; rm -r /etc/systemd/system/spud-flowd.service.d
    systemctl daemon-reload
    rm /usr/local/libexec/spudguard/spud-flowd /usr/local/share/doc/spudguard/FLOWD-INSTALL.md
    rm -r /etc/spud-flow /var/lib/spud-flow; userdel spud-flow   # and /var/lib/spud-flow-out if made
## Known limits

- **UDP flow export is unauthenticated: the source address can be forged.** Start the service only
  after the network owner has restricted who can send to the port (`IPAddressAllow=` above and the
  router's own configuration). Installing it on a real host needs the owner's approval.
- **The exporter allowlist is not authentication.** Anyone on the path can send datagrams that claim
  an allowed address, and their templates and records look like real ones. List exporters as single
  addresses (`192.0.2.10/32`), not networks, and have the firewall pass only the exporter's address
  (and, where the router lets you fix it, its source port). Inside the service, a datagram without a
  valid export header makes no state; one address holds at most `flow.limits.max_ports_per_address`
  source ports (default 4; a new port replaces that address's least recently seen one), and a full
  exporter table (`max_exporters`, default 32) reuses an entry that has no stream or has been quiet
  for 60 seconds, but never pushes out an active exporter (the newcomer is refused and counted). Each
  replacement drops that entry's templates and is counted in `exporters_evicted`; a value that keeps
  rising means forged or misconfigured senders. A flood from the real address and port still uses up
  that exporter's rate budget; only the firewall can stop that.
- Without `state`, detector learning is in memory only and is lost on restart. A bad or stale state
  file is set aside as `<name>.rejected.<unix time>` (`-1`, `-2` added for more in one second); the
  newest four such copies are kept and older ones removed, an older build's single `<name>.rejected`
  counting as the oldest. Other files are never touched. The service then starts with
  nothing learned (`state_loaded: rejected`, `state_reject_reason` in health), with one exception:
  a file refused only because it is older than `state_max_age_secs` (`state_reject_reason:
  state_too_old`) keeps its learned devices and administration paths, which do not depend on the
  age (`detector.known_devices` and `detector.admin_paths` show them); only its learning start times
  are not used. A file that is old and also invalid keeps nothing. The service then learns new
  devices and administration paths without alerting for at most `state_rejected_learn_secs` (default
  `3600`, `0` to `86400`; `0` reports every device and path at once), not the normal day;
  `state_relearn_until_unix` in health says when that ends. A first start with no file keeps the
  normal periods (one hour for devices, one day for paths).
- Scan and upload counts (5-minute and 1-hour windows) are not saved: they restart with the process.
  `detector.windows_complete` is `false` until an hour has passed since start. A restart therefore
  hides an upload split across it (each part under the threshold), a scan split across it, and the
  record of flows without a byte count from before it. Alert suppression is not saved either, so
  an alert that fired just before a restart can fire again just after it.
- Record rotation caps total record-disk use at about `max_record_file_bytes * (keep_rotated_files + 1)`.
  Alerts are append-only and are not rotated.
- One process, one listener address; no template export, no anomaly scoring, no enforcement, and no
  control socket: the JSON configuration and the health file are the whole interface.
