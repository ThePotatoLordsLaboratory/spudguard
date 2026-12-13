# spud-netsensord: the SpudGuard network sensor
## What it is
`spud-netsensord` captures the traffic **to and from the host it runs on**, on one interface, and
writes privacy-typed `conn`, `dns`, `tls` and `http` metadata records as JSON lines. It sees only
that host's own traffic: it is not a span port, a mirror or a tap, and it cannot see traffic between
other machines. It never blocks traffic, sends nothing anywhere and holds flow state in memory.
## What it records and what it never records
- Records hold times, durations, byte and packet counts, transport and connection state, DNS
  answer type and status, TLS version/cipher/flags, HTTP method/status/lengths, and the endpoint
  addresses and ports of the connection, as the sensor core already emits.
- It **never** records DNS names or questions, TLS server names or certificates, URLs, headers,
  cookies, or any packet payload. None of that reaches the record file, the health file or the log.
## What it needs
- A fixed service account (`spud-netsensor`), the unit `spud-netsensord.service`, and the binary at
  `/usr/local/libexec/spudguard/spud-netsensord`.
- The one capability `CAP_NET_RAW`, to open the capture socket. Nothing else.
- `/etc/spud-netsensor/netsensord.json`, a JSON file read at start (`--check` validates it):
  `{"interface":"eth0","records":"/var/lib/spud-netsensor/records.jsonl",`
  `"health":"/var/lib/spud-netsensor/health.json","health_interval_secs":30,`
  `"max_record_file_bytes":67108864,"keep_rotated_files":4}`
  `interface` is a plain interface name (no `any`); `records` and `health` are absolute paths.
  Optional engine limits: `max_flows`, `parser_budget_bytes`, `max_pending_app`. Optional
  `quiet_after_secs` (default `300`, `10` to `86400`): no frame for that long is the `quiet` state.
- A private directory: `/var/lib/spud-netsensor`, `0700`, owned by `spud-netsensor` (the unit's
  `StateDirectory`). Files are `0600` (the record files may instead go to a group-readable
  directory, below); symlinks are refused.
## How to install

    install -d -m 0755 /usr/local/libexec/spudguard /usr/local/share/doc/spudguard
    install -m 0755 spud-netsensord /usr/local/libexec/spudguard/spud-netsensord
    install -m 0644 spud-netsensord.service /etc/systemd/system/spud-netsensord.service
    install -m 0644 SENSORD-INSTALL.md /usr/local/share/doc/spudguard/SENSORD-INSTALL.md
    useradd --system --home /var/lib/spud-netsensor --shell /usr/sbin/nologin spud-netsensor
    install -d -m 0750 -o root -g spud-netsensor /etc/spud-netsensor
    install -m 0640 -o root -g spud-netsensor netsensord.json /etc/spud-netsensor/netsensord.json
    systemctl daemon-reload && systemd-analyze verify /etc/systemd/system/spud-netsensord.service
    spud-netsensord --config /etc/spud-netsensor/netsensord.json --check   # prints config_ok
    systemctl start spud-netsensord
The unit has no `[Install]` section: nothing enables it. Enabling it is a separate decision.
## A manager on the same host (optional)
The manager (`spudd`, another account) reads `records.jsonl` through `[feeds.netsensor]`. It cannot
read the private directory, so give the record files their own directory that the manager's group
may read, as `spud-feedsd` does. Nothing changes until `netsensord.json` names it. Replace
`MANAGER_GROUP` with the manager account's group; this service never chooses, creates or looks up
that group.

    install -d -m 2750 -o spud-netsensor -g MANAGER_GROUP /var/lib/spud-netsensor-out
    # netsensord.json: "shared_output_dir":"/var/lib/spud-netsensor-out",
    #                  "records":"/var/lib/spud-netsensor-out/records.jsonl"
    install -d -m 0755 /etc/systemd/system/spud-netsensord.service.d
    # shared-output.conf -> [Service] / ReadWritePaths=/var/lib/spud-netsensor-out
    install -m 0644 shared-output.conf /etc/systemd/system/spud-netsensord.service.d/shared-output.conf
    systemctl daemon-reload
    sudo -u spud-netsensor /usr/local/libexec/spudguard/spud-netsensord --config /etc/spud-netsensor/netsensord.json --check
    # prints shared_output_dir path=... owner_uid=... group_gid=... mode=2750, then config_ok

Then in the manager's site file (`agent_id` names this machine, one of `[feeds.agents.devices]`):
`[feeds.netsensor]` with `path = "/var/lib/spud-netsensor-out/records.jsonl"` and `agent_id = "002"`.
- **Rules.** The directory must exist, not be a symbolic link, be owned by `spud-netsensor`, have
  mode exactly `2750` and not be (or be inside) the health file's directory; `records` must be
  directly in it and `health` may not be. Record files are created `0640` (whatever the umask)
  and get the directory's group from the set-group-id bit. At start the current file and the
  rotated `.1` to `.keep_rotated_files` already there must each be `0640`, single-link, owned by
  `spud-netsensor`, with the directory's group. The service and `--check` refuse anything else with
  one code: `shared_output_dir_missing`, `_symlink`, `_not_directory`, `_wrong_owner`,
  `_group_writable` (group or others may write), `_mode`, `_inside_state_dir`, `_invalid`
  (relative, `/` or `..`), `records_not_in_shared_output_dir`, `private_file_in_shared_output_dir`,
  `shared_output_file_group_writable`, `_mode`, `_wrong_group`, `_wrong_owner`, `_unsafe`
  (symbolic link, hard link, not a regular file).
- **Removed records.** When the current file is full, the oldest rotated file (`.keep_rotated_files`)
  is removed whether or not the manager has read it. What is removed is counted since start:
  `rotated_files_removed`, `rotated_records_removed` and `rotated_bytes_removed` in health, and the
  first two plus `rotated_files_uncounted` (a removed file whose lines could not be read) in the
  status record. A file left from before the start is counted by reading it once (64 KiB at a
  time). If records were removed while the manager was behind, they are lost to it; raise
  `keep_rotated_files` or `max_record_file_bytes` if this happens.
- **Rotation.** A rotation renames, so `records.jsonl.1` is the same file the manager was reading
  (same identity, mode and group) and the new `records.jsonl` is created `0640` like the first.
- **Switching.** The old private files stay where they are and are no longer written.
- **Removing.** Drop the two keys, the drop-in and `/var/lib/spud-netsensor-out`.
## How to check it works
`systemctl status spud-netsensord` should say `active (running)`, and the health file should be
newer than `health_interval_secs`. In `/var/lib/spud-netsensor/health.json`:
- `frames_seen` rises and `seconds_since_last_frame` stays small: the interface is being read.
- `records_emitted` and `record_lines_written` follow it; `record_bytes_current` stays below
  `max_record_file_bytes` and `rotations` rises instead.
- `degraded`, `fault`, `last_error`: `false`, `null`, `null` in a healthy run. `degraded` true with
  nonzero `loss_indicators` means traffic was not fully seen or reported.
- `capture_loss_observable` is `true` on a live interface. Packets the kernel dropped show as
  `capture_dropped_total` (since start); each statistics read in which that number rose is one
  `capture_loss_events`, and `last_capture_loss_at_unix` is when the last one was seen.
  `capture_loss_recent` is `true` for five minutes after a loss: capture runs but is degraded.
  Loss does **not** stop the service (it used to: each stop and restart lost the flow state and
  15 seconds of traffic). The log gets at most one line per ten minutes while new loss is seen,
  counts only: `netsensord_capture_loss dropped_total=N loss_events=M capture=continuing`
  (`capture_loss_log_lines` counts them). `stopped` is `true` only in the final record of a clean
  stop.
## The status record (for a watcher)
Beside the record file, in the same directory and with the same access (`0600` in the private
directory, or `0640` with the manager's group in the shared one), the service rewrites
`netsensor-status.json` every `health_interval_secs` and once at the end. It is replaced whole
(temporary file, then rename); nothing else in that directory changes. Keys:
`schema` (`spudguard.netsensor-status.v1`), `generated_at_unix`, `started_at_unix`, `interval_secs`,
`interface`, `state`, `link_state`, `frames_seen`, `last_frame_at_unix`, `seconds_since_last_frame`,
`quiet_after_secs`, `capture_loss_observable`, `seconds_since_capture_stats`,
`capture_dropped_total`, `capture_loss_events`, `last_capture_loss_at_unix`, `capture_loss_recent`,
`fault`, `rotated_files_removed`, `rotated_records_removed`, `rotated_files_uncounted`,
`clock_steps_back`, `fragments_seen`, `fragment_bytes`, `last_fragment_at_unix`. No address, name or
packet content.

How to read `state`:
- `running`: frames arrive, no recent loss.
- `quiet`: capture works and the link is not down, but no frame for `quiet_after_secs`. A busy
  host is rarely quiet that long; check the host.
- `degraded`: the kernel dropped packets in the last five minutes; capture goes on.
- `blind`: the interface's link is down (`link_state` from `/sys/class/net/<interface>/operstate`
  is `down`, `lowerlayerdown`, `dormant`, `notpresent` or `testing`): nothing can be seen.
- `stopped` / `faulted`: the last record of a clean stop, or of a stop on a fault (`fault` names it).
- **dead**: `generated_at_unix` is older than about three `interval_secs`. The process is gone or
  stuck, whatever `state` says.

The health file carries the same `capture_state`, `link_state` and `seconds_since_capture_stats`,
and `status_write_failures` (a failed status write is retried at the next interval; capture goes
on).
## How to remove it
    systemctl stop spud-netsensord; systemctl disable spud-netsensord   # disable only if enabled
    rm /etc/systemd/system/spud-netsensord.service; rm -rf /etc/systemd/system/spud-netsensord.service.d
    systemctl daemon-reload
    rm /usr/local/libexec/spudguard/spud-netsensord
    rm /usr/local/share/doc/spudguard/SENSORD-INSTALL.md
    rm -r /etc/spud-netsensor /var/lib/spud-netsensor; userdel spud-netsensor   # and /var/lib/spud-netsensor-out if made
## Known limits
- **It sees only its own host's traffic.** Installing it on a real host needs that host's owner's
  approval; the owner is the one who enables the unit. Nothing here was started by the build.
- If the host's clock steps back more than five seconds (for example a clock that ran ahead is
  corrected), the sensor finalizes its open flows and continues on the new time;
  `loss_indicators.clock_steps_back` and the status record's `clock_steps_back` count it. Records
  of flows whose times lie after the corrected clock are refused and counted in
  `records_projection_rejected`, never written with impossible times. Smaller steps back are
  reordering and are counted in `time_regressions`, as before.
- Kernel drops are counted and reported (above), not a reason to stop: records around a loss may
  be incomplete, and the health and status files say when. The service still stops when capture
  cannot continue: a read failure, statistics that go backwards or stop arriving.
- **IP fragments are counted, not reassembled.** A fragmented datagram (even its first fragment,
  which holds the ports) makes no flow and no record, so traffic can be hidden from this sensor by
  fragmenting it, and large DNS answers fragment on their own. How much is missing is said:
  `fragments_seen`, `fragment_bytes` and `last_fragment_at_unix` in the status record,
  `loss_indicators.decode_fragments` and `fragment_bytes` in health. A few fragments now and then
  are normal; a steady count is worth a look.
- IPv6 extension headers are walked up to 16 headers and 2,048 bytes. A longer chain, one that runs
  past its packet, and ESP or Mobility payloads make no flow and are counted in `loss_indicators`
  (`decode_extension_limit`, `decode_extension_truncated`, `decode_unsupported_protocol`).
  `ipv4_mapped_frames` in health counts IPv6 packets with an IPv4-mapped address (`::ffff:a.b.c.d`),
  which no host should send; their records keep that form and never join the plain IPv4 address's.
- The flow table holds at most `max_flows` flows (default 8,192). When it is full, an unanswered
  flow (no reply yet) among the 64 nearest their timeout is closed early first; a connection with
  traffic both ways is closed early only when none is. Each early close is counted in
  `loss_indicators.flows_evicted` and splits that flow's record.
- QUIC/DTLS and VLAN stacks deeper than two are counted, not decoded; HTTP bodies are not decompressed. Records are files only: nothing
  forwards, uploads or indexes them.
