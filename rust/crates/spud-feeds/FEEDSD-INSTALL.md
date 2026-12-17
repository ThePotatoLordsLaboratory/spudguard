# spud-feedsd: receivers for the gateway, storage and DNS servers

## What it is

`spud-feedsd` takes what three servers send and writes the manager's extra-input files:

- **Network gateway** (UniFi): event messages in the Common Event Format, by UDP (syslog framing; the
  CEF payload may start up to 1,024 bytes into the datagram) or from a file of recorded messages.
  The prefix must be a single line without controls except horizontal tabs. The CEF payload
  keeps its own whitespace and escape rules. Both inputs limit the datagram to 65,536 bytes
  after decoding.
  Each becomes one `unifi-cef-v1` line in `unifi.jsonl`.
- **Storage server** (TrueNAS): either the older collector's documents,
  `{"operation":"admit","events":[...]}` and `{"operation":"publish","summary":{...}}`, from a file of
  recorded documents, or **its own collector**, which fetches the server's audit rows over its
  management interface with an API key (see "The storage-server collector" below). Audit events
  become `truenas-audit-v1` lines in `truenas.jsonl`; the health summary is written whole to
  `nas-health.json`.
- **DNS server**: the producer's `{"summary":{...},"cases":[...]}` documents, from a file
  of recorded documents. The producer is `spud-dns-fetch` (see "The DNS fetcher" below). The summary is written whole to `dns-context.json`. The manager has no DNS
  input yet, so nothing reaches its queue from this source.

For the same received message it writes the same bytes, and so the same event id, as the old
system's receiver and exporter. It sends nothing anywhere except the collector's queries to the
configured storage servers, never blocks traffic, and never trusts a field of a message for identity: the source address is where the datagram came from and must be
configured; the stream id is configuration; the sequence number is its own.

## What it needs

- A fixed service account (`spud-feeds`), the unit `spud-feedsd.service`, the binary at
  `/usr/local/libexec/spudguard/spud-feedsd`.
- `/etc/spud-feeds/feedsd.json`, read at start (`--check` validates it). Example, all values made up:

      {"state_dir": "/var/lib/spud-feeds", "output_dir": "/var/lib/spud-feeds-out",
       "max_output_file_bytes": 67108864, "keep_rotated_files": 4,
       "health_interval_secs": 30, "poll_interval_ms": 500,
       "unifi": {"allowed_sources": ["192.0.2.1"],
                 "udp": {"bind": "192.0.2.5:5515", "stream": "<32 lowercase hex>",
                         "rate_per_second": 50, "burst": 200},
                 "files": [{"name": "replay", "path": "/var/lib/spud-feeds-in/unifi.rec",
                            "shape": "receiver_row", "stream": "<the old receiver's stream id>"}]},
       "truenas": {"endpoints": ["nas-a.example.test"],
                   "files": [{"name": "collector", "path": "/var/lib/spud-feeds-in/truenas.rec"}]},
       "dns": {"site_id": "<the producer's site id>", "source_label": "<the producer's fixed source value>",
               "files": [{"name": "producer", "path": "/var/lib/spud-feeds-in/dns.rec"}]}}

  Every section is optional; at least one input is required. There is no default listener.
  `allowed_sources` are compared as text exactly as received, so write them in canonical form
  (`2001:db8::1`, not `2001:DB8:0::1`). Stream ids must differ between inputs; make a new one for
  the listener (for example `openssl rand -hex 16`). `endpoints`, `site_id` and `source_label` (the fixed
  `source` value the DNS producer writes, which names the product) are site values: copy them from
  the old system's code and configuration, never into this repository.
  `unifi.mapping_version` (optional, `2` by default, or `1`): which gateway event mapping is
  written. Version 2 adds `"mapping_version": 2`, plain names for the gateway's known classes and
  the bounded class-200 signature name, policy name and risk (see `UNIFI-IPS.md`). A manager built
  before version 2 refuses those events (counted as `rejected_invalid_schema` on its gateway input,
  and skipped), so upgrade the manager first; `1` writes today's records byte for byte, for that
  manager. A receiver built before this option refuses a configuration that names it.
- Recorded input lines (one per line; see `src/record.rs`). Each `received_at` is an ISO 8601
  time with an offset, at most 64 characters and free of controls and line separators.
  - gateway `recorded`: `{"received_at":"2026-01-01T00:00:00.5+00:00","source_ip":"192.0.2.1","raw_b64":"..."}`
  - gateway `receiver_row`: the old receiver's row: `id`, `received_at`, `source_ip`, `raw_b64`,
    `sha256`, `canonical_json`. The row id is the sequence number.
  - storage and DNS: `{"received_at":"...","document":{...}}`.
- `/var/lib/spud-feeds` (`0700`, the unit's `StateDirectory`) and `/var/lib/spud-feeds-out`
  (`2750`, owner `spud-feeds`, group the manager's account) for the outputs, created `0640`.
  Symbolic links are refused for every file it writes.

## How to install

    install -d -m 0755 /usr/local/libexec/spudguard /usr/local/share/doc/spudguard
    install -m 0755 spud-feedsd /usr/local/libexec/spudguard/spud-feedsd
    install -m 0644 spud-feedsd.service /etc/systemd/system/spud-feedsd.service
    install -m 0644 FEEDSD-INSTALL.md /usr/local/share/doc/spudguard/FEEDSD-INSTALL.md
    useradd --system --home /var/lib/spud-feeds --shell /usr/sbin/nologin spud-feeds
    install -d -m 2750 -o spud-feeds -g MANAGER_GROUP /var/lib/spud-feeds-out
    install -d -m 0750 -o root -g spud-feeds /etc/spud-feeds
    install -m 0640 -o root -g spud-feeds feedsd.json /etc/spud-feeds/feedsd.json
    install -d -m 0755 /etc/systemd/system/spud-feedsd.service.d
    # with a listener: gateway.conf -> [Service] / IPAddressAllow=<the gateway's address>
    # with the collector: storage.conf -> [Service] / IPAddressAllow=<each storage server's address>
    # files only:      offline.conf -> [Service] / PrivateNetwork=yes
    systemctl daemon-reload && systemd-analyze verify /etc/systemd/system/spud-feedsd.service
    sudo -u spud-feeds /usr/local/libexec/spudguard/spud-feedsd --config /etc/spud-feeds/feedsd.json --check
    systemctl start spud-feedsd

The unit has no `[Install]` section: nothing enables it. Then point the manager's site file at the
outputs: `[feeds.unifi] path = "/var/lib/spud-feeds-out/unifi.jsonl"` and
`[feeds.truenas] path = "/var/lib/spud-feeds-out/truenas.jsonl"` (with the same `endpoints`).

## Running beside the old system

Only one program can listen on a port, and the old receiver keeps the gateway's port during the
changeover. Do not stop or reconfigure it. Use one of these, in this order:

1. **Replay, no listener.** Copy the old receiver's rows into a `receiver_row` file with the old
   stream id. The events come out byte-identical to what the old exporter writes, so the manager
   counts them as duplicates. This is the parity check on real traffic.
2. **A second port.** Have the gateway also send to another port (for example 5515) and listen
   there with a new stream id. Same messages, different receiver: the events are equal except for
   `observed_at` (this receiver's clock), `source_occurrence` (this stream) and so `event_id`. The
   manager then holds each message twice; use a separate test manager or keep the manager on the
   old file until the switch.
3. **Switch.** Stop the old receiver, give this listener the old port, point the manager at the
   new files. The manager's follower starts the new path from its beginning (counted as a replaced
   file); events already admitted are duplicates.

Never write to the old exporter's files: two writers on one file break the follower's place.

## How to check it works

`systemctl status spud-feedsd` says `active (running)`, and `/var/lib/spud-feeds/health.json` is newer
than `health_interval_secs`. In it:

- `inputs.<source>:<name>`: `state` (`following` or `waiting_for_file`), `lines`, `events_written`,
  `retention_only_not_written`, `repeats_not_written`, `ips_values_dropped` (class-200 details
  present but refused by their bounds and written as null; mapping version 2 only),
  `unclassified_classes` (written gateway events of a class the decoder does not name, counted by
  class number, at most 32 numbers; the rest in `unclassified_classes_other`),
  `class_titles_dropped`, `reply_like_blocks` and `context_records` (see "Gateway event context"
  below; the first three are counted with or without the context file), `refused`
  (counts by the old adapters' own
  codes, such as `invalid_source_or_time`, `missing_cef`, `nas_retention_only`), and `reader`
  (`truncated`, `replaced_while_stopped`, `unfinished_last_lines`).
- `udp`: `datagrams`, `accepted`, `source_not_allowed`, `rate_limited`, `datagram_too_large`,
  `next_sequence`, `sequence_reserved_through`; `limit_state` (`limiting` while datagrams from an
  allowed address were dropped by the rate limit in the last minute, else `ok`),
  `rate_limited_last_minute` and `source_not_allowed_last_minute`. `limiting` means real gateway
  messages may be lost: either the gateway is unusually loud, or someone on its segment is sending
  with its address. The UDP input trusts the source address only, which any host on the same
  segment can forge; keep the gateway's messages on a segment (or link) only it and this machine
  share. `IPAddressAllow` in the unit does not stop forging on the segment.
  Two times, each a whole number of seconds since 1970:
  - `last_datagram_at`: the last datagram accepted from an allowed source (the moment `accepted`
    last went up), whatever became of it: written, retained only, or a repeat. A datagram from a
    source not allowed, over the rate limit, empty or too large does not move it.
  - `last_event_written_at`: the last time an event from the UDP input was written to the event
    file and synced.

  Both are kept across a restart in `udp-times.json` in the state directory (see "Times kept
  across a restart" below), so after a start they may be older than `started_at_unix`; that is how
  a reader tells a time from before this start. Each is absent only while it is not known: a new
  installation, a first start after the upgrade that added the file, or a saved time that was
  dropped. Read an absent member as "not known", not as "never". Together they tell quiet from broken: the event file can go hours without a new
  line while `last_datagram_at` keeps moving (the gateway sent only retention-only messages, which
  are counted in `retention_only_not_written` and not written). A recent `last_datagram_at` with an
  old event file means the receiver is working; an old or absent `last_datagram_at` with a running
  service means nothing allowed has arrived.
- `outputs`: lines, current bytes, `rotations`, `syncs`, `unfinished_tail_removed`.
- `state`: `running`, `stopped` after a clean stop, or `failed` with `last_error`.
- `threads`: `collector` and `storage_extras` when configured, each `running` or `ended`. `ended`
  while `state` is `running` means that thread stopped on its own (a fault: the gateway and file
  inputs go on, the storage server is no longer read); `last_error` is then
  `collector_thread_failed` and each server under `collectors` says `failed`. Restart the service.
- `receiver_health_errors`: failed publications of `receiver-health.json` (below) since start.
- `udp.saved_times_in_future`, `udp.saved_times_invalid`, `udp.saved_times_write_errors`: see
  "Times kept across a restart".

**Times kept across a restart.** The two UDP times are saved in `udp-times.json` beside
`state.json` (same private directory, same atomic write, mode `0600`):

    {"format":"spudguard.feeds-udp-times","version":1,"stream":"<the UDP stream id>",
     "last_datagram_at":1767225628,"last_event_written_at":1767225500}

They are saved only when the state file is saved anyway (a recorded input moved, or a new block
of datagram numbers was reserved: the first datagram after each start, then every 1,024), and
once more at a clean stop. There is no write per datagram. At a start each time is taken only
when it is a whole number of seconds not after the present. A time in the future is dropped and
counted in `saved_times_in_future`. A time that is not a whole number, or a file that cannot be
read, is of another format or belongs to another stream, is dropped and counted in
`saved_times_invalid`. The receiver starts either way. With no file (a new installation, or the
first start after this upgrade) both times are unknown, with no refusal and no migration step. A
failed save is counted in `saved_times_write_errors`; the earlier saved value stays. The file is
separate from `state.json` on purpose: older builds refuse unknown members in `state.json`, so a
rollback would otherwise refuse to start. An older build ignores `udp-times.json`.

A sudden stop (a crash, a kill, a power loss) may lose the newest values since the last save;
the values saved before it are kept. This only errs towards "not heard": a restored time is
never newer than what really happened.

**The published receiver health.** `health.json` is private to the receiver's account. With each
health write (at start, every `health_interval_secs`, when a worker thread ends, and at a stop) the
receiver also publishes `receiver-health.json` in the output directory, next to `nas-health.json`
and `dns-context.json`. It is written the same way as those files (a fresh temporary, fsync,
rename; mode `0640`, readable through the directory's group by the manager's account). It holds
only what that account needs to tell a quiet receiver from a stopped one:

    {"schema":"spudguard.feeds-receiver-health","version":1,"written_at_unix":1767225630,
     "started_at_unix":1767225000,"state":"running",
     "udp":{"last_datagram_at":1767225628,"last_event_written_at":1767225500}}

`state` is the same word as in `health.json` (`running`, `stopped` after a clean stop, `failed`).
`udp` is `null` without a UDP input; each time is `null` until known (kept across a restart, as
above, so it may be older than `started_at_unix`). No pid,
counts, names, addresses or collector detail are in it. A failure to publish it is counted in
`receiver_health_errors`, tried again at the next health write, and never stops the receiver. The
name is reserved: a configured output named `receiver-health.json` is refused
(`config_output_name_repeated`). A file older than a few health intervals with `state` `running`
means the receiver has stopped without saying so.

The manager's own health shows the same lines arriving under `feeds.unifi` and `feeds.truenas`.

## The storage-server collector

The collector connects to each configured storage server, logs in with an API key and asks for
audit rows (`SYSTEM` and `SUDO`, the five fields `audit_id`, `message_timestamp`, `event`, `success`,
`service`; this query never asks for user names, commands or addresses: the optional context file,
"Who and what for storage audit events" below, reads them separately and never changes an event). It replaces the older collector and its
publisher: for the same server name and the same rows it writes byte for byte the events they hand
on, with the same ids, so at the switch the manager sees duplicates, not new events. Only failures
and the `SYSTEM` `ESCALATION` event become events; other rows are counted and never written.

**Configuration** (inside `truenas`; all values made up):

    "truenas": {"collect": {
        "poll_interval_secs": 60, "step_timeout_secs": 10, "poll_deadline_secs": 50,
        "query_budget": 12, "max_backoff_secs": 900, "max_catch_up_secs": 86400,
        "servers": [
          {"name": "store-a", "address": "192.0.2.20",
           "ca_file": "/etc/spud-feeds/store-a.pem", "sha256": "<64 lowercase hex>",
           "credential_file": "/var/lib/spud-feeds/credentials/store-a.json",
           "bind": "192.0.2.5"},
          {"name": "store-b", "address": "192.0.2.21", "port": 443,
           "sha256": "<64 lowercase hex>",
           "credential_file": "/var/lib/spud-feeds/credentials/store-b.json"}]}}

- `name` is the server's endpoint name. It must be the name the older collector used for that
  server (the `endpoint` in its credential file), or the event ids will differ. Put the same names
  in the manager's `[feeds.truenas] endpoints`.
- At most two servers (the health summary holds at most four server-and-service entries).
- `poll_interval_secs` 30 to 3600; `step_timeout_secs` 2 to 20 (each connect, handshake and
  answer); `poll_deadline_secs` at least two steps and less than the interval; `query_budget` 2 to
  32 queries per server per poll; `max_backoff_secs` the interval to 3600; `max_catch_up_secs` 600
  to 604800.
- `truenas.endpoints` and `truenas.files` (the recorded documents of the older collector) may stay
  for other servers, but a server name may not be both collected and listed in `endpoints` while
  recorded files are configured (`config_server_also_pushed`). With recorded files present, give the
  collector its own `"health_snapshot": "nas-health-collected.json"`
  (`config_health_snapshot_shared` otherwise). With the collector alone, `endpoints` may be empty.

**The credential file** is the older collector's file, unchanged: one JSON object with exactly
`endpoint`, `username`, `api_key`, `api_key_id`, `expires_at`. Copy it without opening or printing
it, as root, straight into place:

    install -d -m 0700 -o spud-feeds -g spud-feeds /var/lib/spud-feeds/credentials
    install -m 0600 -o spud-feeds -g spud-feeds OLD_CREDENTIAL_FILE /var/lib/spud-feeds/credentials/store-a.json

It must be a regular file (not a symbolic link), with one link, owned by `spud-feeds`, with no group
or other permission bits, at most 4,096 bytes, in a folder owned by `spud-feeds` or root that group
and others cannot write. `endpoint` must equal the configured `name`. It is read at every connection,
so a new key can be copied over the old one (with the same `install` line) without a restart. A key
at or past `expires_at` is refused before connecting (`credential_expired`). The key is never
logged, never written to health, state or output files, and never part of an error: refusals are
fixed codes (`credential_mode`, `credential_owner`, `credential_symlink`, `credential_hard_link`,
`credential_form`, `credential_endpoint_mismatch`, `credential_expired`, ...).

**Trusting the server** (there is no way to skip verification; TLS 1.3 only):

- `ca_file`: a PEM file of one to four certificates used as the only trust anchors for that server.
  The server's certificate must chain to one of them, be within its validity dates and carry
  `tls_name` (by default `address`). The server's own self-signed certificate may be the file.
- `sha256`: the SHA-256 of the server's whole certificate (DER), as the older collector's pin. A pin
  alone accepts that exact certificate even if self-signed or past its dates; the handshake is
  still verified with its key. To compute it from a certificate file:
  `openssl x509 -in CERT.pem -outform DER | sha256sum`.
- Both given: both must hold (what the older collector does).

The certificate file is read at start; restart after replacing it. `bind` is an optional local
address to connect from (same family as `address`).

**Network.** The unit keeps `IPAddressDeny=any`. Allow exactly the servers' addresses with a
drop-in, `/etc/systemd/system/spud-feedsd.service.d/storage.conf`:

    [Service]
    IPAddressAllow=192.0.2.20 192.0.2.21

Without it every connection fails with `connect_failed` or `connect_timeout`, which is the safe
failure. Do not combine with the `offline.conf` drop-in (`PrivateNetwork=yes`).

**Check** (as the service account, so ownership is checked as it will be at run time):

    sudo -u spud-feeds /usr/local/libexec/spudguard/spud-feedsd --config /etc/spud-feeds/feedsd.json --check

It checks the configuration, each credential file's place, ownership, mode, form and expiry, and
each certificate file, without connecting and without printing anything from them. On a problem
it prints `server=NAME` and the code and exits 1.

**What to watch** in `health.json`, under `collectors.<name>`:

- `state` (`waiting`, `ok`, `backing_off`), `last_success_unix`, `last_error` (a fixed code),
  `errors` (counts by code), `consecutive_failures`, `backoff_secs` (doubles after each failure up
  to `max_backoff_secs`).
- `credential_days_left`: whole days until the key expires. Replace the key well before it reaches
  0.
- `lag_secs` (and per service under `sources`): how far behind now − 10 seconds the place is. After
  an outage it falls by several minutes per poll (several windows per poll, within `query_budget`).
- `events_last_poll`, `rows_last_poll`, `queries_last_poll`, and the totals in `counters`
  (`events_written`, `received_unique`, `duplicates`, `rows_read`, `queries`).
- Gaps, never silent: `counters.incomplete_source_seconds` (a second with 200 or more rows: 200 are
  kept, completeness unknown), `outages_skipped`/`outage_skipped_seconds` (an outage longer than
  `max_catch_up_secs`: the older part is skipped), `retention_gaps_possible` (after an outage, the
  server's oldest row was later than the place: rows may have been removed by the server before
  they were read; a quiet server looks the same, hence "possible"), `budget_exhausted`,
  `recent_ids_evicted`. The last 16 gaps are listed under `gaps`.
- `server_clock_skew_secs`: the server's clock minus ours at the last connection, read from the
  `Date` of the WebSocket opening answer (`null` when the answer has none);
  `server_clock_skew_large` is true when it is more than 60 seconds either way. Rows carry the
  server's time, so the collector asks up to 10 seconds before the earlier of the two clocks. When
  the server's clock is behind the saved place (it was set back), each poll reads the last 120
  seconds by the server's clock again without moving the place, and counts
  `counters.server_clock_behind_rereads` (the re-read also covers the time since the place was
  last saved). Fix the server's time source when either shows.
- `server_date_missing`: true when the last connection's opening answer had no `Date`, so nothing
  checks our own clock. Keep this machine's clock synchronised, above all for such a server.
- `auth_hold_until_unix`: after 3 `auth_failed` in a row the collector stops signing in (each try
  is a failed sign-in row on the server, and may count towards a lockout) until this time, 6 hours
  on, or until the credential file changes (it is not read for this: its inode, size and times
  are compared). Polls skipped meanwhile fail with `auth_held` and are counted in
  `counters.auth_held_polls`. Put a working key in place and the next poll signs in.
- `counters.clock_resets` and gaps with reason `clock_reset`: our clock was set far ahead (more
  than an hour) and then back, so saved places lay in the future. Instead of refusing every poll
  (`clock_backwards`) until real time caught up, the service starts again from
  `max_catch_up_secs` back (never before where collection started); that span is read again and
  its events may repeat (the manager drops repeated ids). With a server whose clock is not known
  (`server_date_missing`, or not yet connected to since a start), any step back larger than the
  120 seconds the overlap re-reads is handled the same way, at once, with reason `clock_step`:
  while our clock was ahead, the place passed rows the server had yet to write. At the first
  poll after a start, any step back at all is handled that way: how long the service was down is
  not known, so neither is the size of the step. Reading up to
  `max_catch_up_secs` again takes many polls, and new rows come after it (`lag_secs`). Any other
  step back is still refused until the clock has caught up.
- `service_errors`: the services (`SYSTEM`, `SUDO`) the last poll could not read, with the code;
  absent when there are none. Any service not listed was read, unless the connection or the poll
  ended before its turn (it then goes first in the next poll). The poll counts as failed
  (`backing_off`, `last_error`), and while one service is still read the server is asked again
  at the ordinary interval, so `backoff_secs` does not grow.

`nas-health.json` is the summary in the receiving side's form (records, counters, places per
server and service), rewritten after each poll.

**Durability.** Per server and service the collector keeps its place (whole seconds) in
`/var/lib/spud-feeds/collector.json` (owner-only, written whole and atomically). Each poll first
re-reads the last 120 seconds, so a row that arrives late inside that overlap is still collected;
the ids of rows already read there are saved with the place, so nothing is written twice. The place
is saved only after the window's events are appended and synced. A crash between the two writes
the same events again on restart, byte for byte with the same ids, and the manager drops them as
duplicates; nothing is lost. A `collector.json` that cannot be read stops the program
(`collector_state_invalid`); move it aside to start that server over (it then starts 70 seconds
back, counted as `sources_started_without_historical_backfill`).

## The DNS fetcher (`spud-dns-fetch`)

The producer of the DNS documents, replacing the old system's DNS job. That job once stopped
for good: its SQLite store has a 64 MiB page cap, its rows filled the cap before its
100,000-row limit was reached, and from then on every insert failed, so nothing was ever aged out
again. This fetcher cannot wedge that way: before each page is kept it drops rows older than
`retention_secs`, then the oldest rows until the page fits under `max_records`, and counts them
(`metadata_retention_expired`). A page is at most 200 rows and `max_records` at least 200.

**What one run does** (a timer starts it every minute, as the old job ran):

1. Runs `ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
   -o UserKnownHostsFile=PIN -o ConnectTimeout=5 -o ConnectionAttempts=1 -o ServerAliveInterval=5
   -o ServerAliveCountMax=2 -o ClearAllForwardings=yes [-b BIND] -i IDENTITY USER@HOST metadata-v2`
   with `{"after_id":…,"anchor":…,"limit":200}` on standard input: the old job's call, unchanged,
   to the DNS server's existing restricted export (no change on the DNS server). The answer is at
   most 131,072 bytes, strict JSON, within `timeout_secs`; otherwise the call is ended and counted.
   A `cursor_reset`, `anchor_missing`, `anchor_changed` or `source_epoch_changed` refusal starts a
   new baseline once per run (counted in `continuity_gaps`), as before. While the server holds
   more rows, up to `max_pages` pages are fetched in one run (the old job fetched one).
2. Checks each page as the old store did; a bad page is refused whole and changes nothing.
3. Keeps, per row, only the address, the response code, whether a question was present, the
   source time, the row id and the receive time, in `store.json` (written whole, atomically).
   Domain names and answers are never asked for.
4. Builds the old summary (per-address query counts for the last 900 seconds) and appends
   `{"received_at":…,"document":{"summary":…,"cases":[]}}` to `output`, after checking it with
   the receiver's own validator. A document is written even when fetching failed; its `status` is
   then `unavailable` once the last success is more than 150 seconds old.
5. Prints one status line and writes it to `status.json`.

**Device claims (optional, a `controller` block).** Before fetching, the run reads the network
controller's client list (`GET /proxy/network/integration/v1/sites/SITE/clients?offset=N&limit=200`,
the only paths it can ask for; `max_pages` pages of 200 at most, each call within `timeout_secs`,
each answer at most 2 MiB of strict JSON; anything but `200` is refused). TLS is accepted only
from the certificate whose SHA-256 is `sha256` and only if it carries `tls_name`; the address is
connected to directly. A complete list becomes a snapshot in `inventory.json` (the newest
`keep_snapshots` are kept). Each new query row is then claimed for a device (MAC) only when two
snapshots at most 150 seconds apart bracket its time, the later one at most 300 seconds old, and
both name the same device, client id and connection time for its address: the old rules. The
summary then lists that address with `mac_claim`, `asset_id` and `identity_assurance`
`controller_time_bracketed_claim` (a claim by the controller, not authenticated identity), and
`inventory_status` is `current` while the newest snapshot is at most 150 seconds old. A
controller failure is counted (`inventory_failed`, the run is `degraded`) and never stops the DNS
rows or the document. **Without a `controller` block** nothing of this runs and the output is
exactly as before: `inventory_status` `unavailable`, `inventory_last_success` `null`, every device
`unresolved`, nothing counted. Case context needs the gateway's retained events, so `cases` is
always empty.

**Configuration**, `/etc/spud-feeds/dns-fetch.json` (all values made up; copy the real host, user,
site id and label from the old job's configuration and code, never into this repository):

    {"state_dir": "/var/lib/spud-dns-fetch",
     "output": "/var/lib/spud-dns-fetch-out/dns.jsonl",
     "max_output_file_bytes": 8388608, "keep_rotated_files": 2,
     "site_id": "<the receiver's dns.site_id>",
     "source_label": "<the receiver's dns.source_label>",
     "max_pages": 10, "retention_secs": 1200, "max_records": 20000,
     "ssh": {"program": "/usr/bin/ssh",
             "host": "192.0.2.53", "user": "<the export account>",
             "identity": "/run/credentials/spud-dns-fetch.service/dns-export-identity",
             "known_hosts": "/etc/spud-feeds/dns_known_hosts",
             "bind_address": "192.0.2.10",
             "connect_timeout_secs": 5, "timeout_secs": 20},
     "controller": {"address": "192.0.2.1", "port": 443,
                    "tls_name": "controller.example.test",
                    "sha256": "<64 lowercase hex: SHA-256 of the controller's certificate (DER)>",
                    "site": "<the controller's site id, a lowercase UUID>",
                    "key_file": "/run/credentials/spud-dns-fetch.service/controller-key",
                    "bind_address": "192.0.2.10",
                    "timeout_secs": 8, "max_pages": 2, "keep_snapshots": 8}}

Only `state_dir`, `output`, `site_id`, `source_label` and `ssh.host`, `ssh.user`, `ssh.identity`,
`ssh.known_hosts` are required; the rest are the defaults shown. `bind_address` is optional.
Limits: `max_pages` 1–50; `retention_secs` 1,200 (the 900-second summary window plus the old case
context's 300 seconds) to 604,800 (the old seven days); `max_records` 200–100,000 (the old
limit); `timeout_secs` 1–120. The `controller` block is optional; in it `address`, `tls_name`,
`sha256`, `site` and `key_file` are required (copy the address, pin, TLS name and site from the
old job, never into this repository), `timeout_secs` 1–30, `max_pages` 1–10, `keep_snapshots`
2–64. The key file holds only the key (32–64 of `A-Z a-z 0-9 _ -`). Unknown keys are refused. The receiver reads the output with

    "dns": {"site_id": "<same>", "source_label": "<same>",
            "files": [{"name": "fetch", "path": "/var/lib/spud-dns-fetch-out/dns.jsonl"}]}

**Install** (nothing here starts or enables anything):

    install -m 0755 spud-dns-fetch /usr/local/libexec/spudguard/spud-dns-fetch
    install -m 0644 spud-dns-fetch.service spud-dns-fetch.timer /etc/systemd/system/
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin spud-dns-fetch
    install -d -m 2750 -o spud-dns-fetch -g spud-feeds /var/lib/spud-dns-fetch-out
    install -m 0640 -o root -g spud-dns-fetch dns-fetch.json /etc/spud-feeds/dns-fetch.json
    install -m 0644 -o root -g root dns_known_hosts /etc/spud-feeds/dns_known_hosts   # the host pin
    install -d -m 0700 -o root -g root /etc/spud-feeds/credentials
    # the export key: a NEW key for this account, its public half added to the export account's
    # authorized_keys with the same forced command and source restriction as the old job's key
    install -m 0600 -o root -g root dns-export-identity /etc/spud-feeds/credentials/dns-export-identity
    install -d -m 0755 /etc/systemd/system/spud-dns-fetch.service.d
    # dns.conf -> [Service] / IPAddressAllow=<the DNS server's address>
    # only with a controller block: the read-only API key, and in dns.conf also the controller's
    # address and the credential line (missing key file = the run does not start, so only then):
    #   IPAddressAllow=<the DNS server's address> <the controller's address>
    #   LoadCredential=controller-key:/etc/spud-feeds/credentials/controller-key
    install -m 0600 -o root -g root controller-key /etc/spud-feeds/credentials/controller-key
    systemctl daemon-reload && systemd-analyze verify /etc/systemd/system/spud-dns-fetch.service
    sudo -u spud-dns-fetch /usr/local/libexec/spudguard/spud-dns-fetch --config /etc/spud-feeds/dns-fetch.json --check
    systemctl start spud-dns-fetch.service      # one run, by hand; then, as a separate decision:
    systemctl enable --now spud-dns-fetch.timer

`/etc/spud-feeds` is `0750 root:spud-feeds`; the fetcher's account also needs to read its own
file there, so either add `spud-dns-fetch` to group `spud-feeds` or make the directory `0755`
(the files in it stay `0640`). The DNS server keeps one cursor per caller only in the caller's
store, so the old job and this fetcher can both call it; but each must use its own key, and only
the new one should feed the manager.

**Check:** `journalctl -u spud-dns-fetch` shows one line per run, for example
`{"status":"ok","accepted":37,"pages":1,"resets":0,"failures":[],"last_error":null,
"last_success":…,"retained_records":5120,"dropped":40,"dropped_total":9120,"store":"loaded",…}`,
and `/var/lib/spud-dns-fetch/status.json` holds the latest. With a controller the line also
has `"controller":{"fetched":true,"pages":1,"clients":…,"claims":…,"omitted":…,"snapshots":8,
"last_success":…,"last_error":null,"failures_total":0,"associated":…,"unresolved":{"not_bracketed":…},
"results_total":{…},"inventory_file":"loaded"}`; a failed read names its fixed code in
`controller.last_error` (`tls_pin_mismatch`, `tls_name_mismatch`, `controller_http_unauthorized`,
`controller_response_limit`, `controller_inventory_incomplete`, `connect_timeout`,
`credential_key`, …). A run that could not fetch says
`"status":"degraded"` with a fixed `last_error` code (`transport_timeout`, `response_limit`,
`restricted_transport_failed`, `next_anchor_mismatch`, …) and the unit is marked failed. A
`store.json` that cannot be read back is replaced by a fresh store (`"store":"replaced_unreadable"`,
one more `continuity_gaps`); one that is a link, owned by another account or readable by others
stops the run (`store_file_unsafe`). Remove: disable the timer, then remove the two units, the
binary, `/etc/spud-feeds/dns-fetch.json`, the credentials, `/var/lib/spud-dns-fetch` and the
account; keep `/var/lib/spud-dns-fetch-out` until the receiver no longer follows it.

## Read-only additions (all off until configured)

These additions are each off unless their settings block is present. None changes a device: every call
is a read. Each record kind goes to its own
file; `spudd` reads a file only where its site file names it. Records are canonical JSON, one per line.

**Names chosen by a device** (account names in sign-in rows and SMB sessions, pool, dataset and
snapshot names, iSCSI initiator and target names, snapshot schedule fields; the gateway's forward
names, allowed-source text and network names) follow one rule: at most the field's length (a
longer name is cut and ends in U+FFFD), and every control, direction (right-to-left override,
isolates, marks), zero-width or other invisible character is replaced by U+FFFD. Each replaced
character is counted (`text_replaced`) and each cut name (`text_cut`): under `counters` in
`truenas-extras.json`, and in the gateway settings status. A sign-in name is never a reason to
refuse its row. Before, a control character made such a value `null` (and refused a sign-in
row), and direction and zero-width characters were kept.

### Who and what for storage audit events (`truenas.collect.context`)

The audit events say only `SYSTEM ESCALATION succeeded` and the server's name; a scheduled job and
a person look the same. With

```json
"collect": { "servers": [ ... ], "context": { "output": "truenas-audit-context.jsonl" } }
```

(`output` is optional; that is its default) the collector writes one
`spudguard.truenas-audit-context.v1` record per event it wrote, to that file. The audit query, the
events and their ids do not change; the manager's `truenas.jsonl` reader is unaffected.

**How.** After a window's events and its place are on disk, the collector asks the server again
for exactly those rows by `audit_id` (5 ids a query, at most 4 such queries per server and poll),
now with the context fields. A context read never holds the place and never fails a poll. Rows
that do not become events (successes other than `SYSTEM ESCALATION`) are never asked for.

**Field sets, widest first.** `detail`: `username`, `address`, `session`, and for `SUDO`
`["event_data.sudo.accept.command","accept_command"]` and `["event_data.sudo.reject.command","reject_command"]`,
for `SYSTEM` `["event_data.syscall.exe","exe"]`, `["event_data.syscall.comm","comm"]` and
`["event_data.syscall.auid","auid"]`. `base`: `username`, `address`, `session`. `account`:
`username`, `address` (these two are known to work; the `MIDDLEWARE` audit uses them). **The
`event_data` paths and `session` are not confirmed against a server.** A server refuses a `select`
naming a path its audit schema does not know. On such a refusal (an `rpc_error_…` code other than
the passing faults below) records are read with the next set down, counted `selects_refused`;
when every set is refused the records say `refused` and nothing is asked for a day. Once `base`
or `account` answers, the collector looks for wider subsets of the same approved detail paths
(never wider than `detail`), one query at a time, **only at the end of a server's poll with the
budget the records left**: a search never costs a record its context, and its answers are not
written. It keeps the set found per server and service. A day later only the full set is asked
again (one query at a poll's end); the subsets are searched again only if that answer changed
(the full set answered, or was refused with another code). A restart starts the search over. A
probe whose rows do not check is dropped and counted `probes_dropped_invalid`; the set in use is
kept. A probe that keeps faulting or answering nothing is dropped after 3 tries
(`probes_dropped_faulting`). Records label a subset `detail` (the record schema has three
labels); health names it (`detail_comm_auid`: base with `comm` and `auid`; `account_…`: without
the session).

**Passing faults.** `rpc_error_ebusy`, `rpc_error_eagain`, `rpc_error_enomem`,
`rpc_error_etimedout` and `rpc_error_internal` are not refusals (`passing_faults`): that chunk is
read again with the next narrower set if the poll has budget left (`fallback_reads`), else it is
`failed`; the remembered set is kept. After 3 in a row on the remembered set, every chunk is read
with the narrower set (health `fallback_from` names the remembered set), and the remembered set is
asked again at a poll's end at most once an hour; when it answers, it reads records again.

**How many queries.** Never more than 4 context queries in one poll of one server, the probes
included. Over time this build asks more than the one before the subset search, always from budget
the records left:

- a search for wider subsets: up to 6 for `SYSTEM` and 2 for `SUDO` when `base` is in use (7 and
  3 when only `account` is), each tried at most 3 times if it faults, fails or answers nothing, so
  at most 24 for both services (30 on `account`). A search starts after a restart, when the daily
  full-set probe is refused with another code than before, and when the set in use is refused and
  a narrower one answers;
- one full-set probe a day a service while a narrower set is in use (at most 3 tries if it faults
  or answers nothing, then the next day);
- one recheck an hour a service while passing faults hold the remembered set back.

On a server that refuses every detail path, each restart costs 7 refused queries: the full set
once while reading (as before), and 6 `SYSTEM` probes from spare budget (the 2 `SUDO` probes as
well when `SUDO` events arrive). After that, one refused query a day a service.

To check by hand, replay as the key's account:

```json
"audit.query": [{"services":["SYSTEM"],
  "query-filters":[["message_timestamp",">=",START],["message_timestamp","<",END],["audit_id","in",["<id>"]]],
  "query-options":{"limit":2,"order_by":["message_timestamp","audit_id"],
    "select":["audit_id","message_timestamp","event","success","service","username","address","session",
              ["event_data.syscall.exe","exe"],["event_data.syscall.comm","comm"],["event_data.syscall.auid","auid"]]}}]
```

**Never asked for or kept:** `event_data` or `service_data` whole, the process title
(`proctitle`, the full command line), sudo's `runargv`, `runenv` and `submitenv`, credentials and
call parameters (`audit_context::REFUSED_FIELDS`). Of a command only the program, its first word,
is kept: the rest is dropped (`action_note: arguments_dropped`); a first word that looks like an
option or an assignment (`-x`, `NAME=value`) is not kept (`action_note: refused`). The account and
session follow the device-text rule above (at most 128 characters each; the program 256); the
address is kept only in canonical form (`ADDR:PORT` loses the port); a login user id of
4294967295 ("unset") is `null`. An account name in a failed sign-in can be whatever someone typed,
including a password typed in the wrong box: it is treated as text, never as a credential, and is
never asked for beyond these rows.

**The record** (every member always present; values only when `state` is `ok`):

```json
{"schema":"spudguard.truenas-audit-context.v1","id":"…sha256 of schema, server, event id…","server":"store-a",
 "service":"SYSTEM","event_id":"evt-…","audit_id":"00000000-0000-4000-8000-0000000000a1","time":1767225600,
 "success":true,"state":"ok","select":"detail","username":"root","user_id":0,
 "action":"/usr/sbin/example-task","action_note":null,"session":"3","address":null}
```

`state`: `ok`; `not_found` (the server returned no such row); `ambiguous` (the event stands for
several identical rows, so one row's context cannot be told from another's); `no_audit_id`;
`refused` (every field set refused); `skipped` (the poll's 4 context queries were spent, as in a
burst of failures); `failed` (a timeout or lost connection); `invalid` (the answer had a member not
asked for, or a row that does not check). The checker is `spud_ingest::event_context::check_audit_context`.

**Health:** each server under `collectors` gains `context`: `select` (the set reading records per
service: `detail`, a subset name, `base`, `account` or `refused`), `fallback_from` (per service,
while passing faults hold the remembered set back), `last_refusal` and `last_fault` (per service,
the last code from the collector's closed list; never server text) and `counts` (`records`,
`states`, `queries` (probes included), `selects_refused`, `passing_faults`, `probes`,
`probes_dropped_invalid`, `probes_dropped_faulting`, `fallback_reads`, `write_failures`,
`text_replaced`, `text_cut`). Nothing is added to `collector.json`.

**Duplicates.** A crash after the events were written and before the place was saved makes the
next poll write the same events again (same ids) and their context records again (same `id`); a
reader keeps one record per `id`.

### Gateway event context (`unifi.context_output`, `unifi.service_ports`)

```json
"unifi": { ..., "context_output": "unifi-context.jsonl", "service_ports": [9443, 2049] }
```

With `context_output` set, the receiver writes a `spudguard.gateway-event-context.v1` record next
to each written gateway event that is a firewall block (class 203) or of a class the decoder does
not name (`category` `unclassified`). The events in `unifi.jsonl` do not change. Records follow
their events in the same flush.

**Firewall blocks: does it look like a late reply?** The gateway reports a block when a server's
reply arrives after it dropped the connection's state. The rule (`spud_ingest::event_context::reply_shape`), in order:

1. both ports present and the transport `tcp` or `udp`, else `not_reply_like` / `ports_missing`;
2. both addresses private (IPv4 `10/8`, `172.16/12`, `192.168/16`; IPv6 `fc00::/7`; not shared
   `100.64/10`, link-local or loopback), else `not_reply_like` / `not_both_private`;
3. the destination port above 1023, else `not_reply_like` / `destination_port_low`;
4. the source port 1023 or below: `reply_like` / `well_known_service_port`; or listed in
   `service_ports` (1 to 65535, at most 64; for site services above 1023 such as the sensor
   gateway's port): `reply_like` / `site_service_port`; else `not_reply_like` / `source_port_not_service`.

So `10.0.0.0:22 → 192.168.0.0:50514` is `reply_like`; an ordinary attempt `10.0.0.0:51515 →
192.168.0.0:22` is `not_reply_like` (`destination_port_low`). **It judges a shape, not intent:** a
packet sent on purpose from a chosen low source port (53, 80, 22, …) to a high port of another
machine on the site has exactly the shape of a late reply and is also marked `reply_like`. The
mark is context for the manager; nothing is dropped, and the event keeps its severity and id.
`reply_like_blocks` counts the marked blocks.

**Unnamed classes.** The record carries the gateway's own title for the event (the CEF header's
name), kept only under the class-200 name rule (1 to 128 characters of printable ASCII, no
leading or trailing space; otherwise `null` and counted in `class_titles_dropped`), and the sorted
names of the extension keys the message carried (at most 32, each 1 to 40 letters, digits or `_`),
**never their values**, which can hold names, addresses or free text. Health counts these events
by class number (`unclassified_classes`) whether or not the file is configured.

```json
{"schema":"spudguard.gateway-event-context.v1","id":"…sha256 of schema and event id…","event_id":"evt-…",
 "class":"203","direction":"reply_like","direction_reason":"well_known_service_port","class_title":null,"extension_keys":null}
{"schema":"spudguard.gateway-event-context.v1","id":"…","event_id":"evt-…","class":"412","direction":null,
 "direction_reason":null,"class_title":"Example Unnamed Event","extension_keys":["UNIFIcategory","src"]}
```

The checker is `spud_ingest::event_context::check_gateway_context`; a record that fails it is not
written and is counted under `refused` as `context_record_invalid`.

**Readers and versions.** `spudd` reads both context files where its site file names them. An older receiver refuses
a configuration that has `truenas.collect.context`, `unifi.context_output` or `unifi.service_ports`
(`config_invalid`): remove them before going back. The state files are unchanged.

### Which device an event is about (`unifi.device_output`)

```json
"unifi": { ..., "device_output": "unifi-device.jsonl" }
```

Off when absent: no device extraction and no label projection at all (both are gated at their entry
points), no file, no new member in `health.json`, every other output byte for byte as before.
**Why a separate file:** the manager's validator accepts exactly the gateway event's key set
(`exact_unifi` in `spud_ingest::native`, which `unifi::project_as` runs on every event) and exactly
eight keys in a gateway context record (`check_gateway_context`); a further key in either is refused
as `invalid_schema`. So the device facts are never added to an event or to the context record. With
`device_output` set, each accepted gateway message (including retention-only client lifecycle
classes `400` to `404`, which are omitted from `unifi.jsonl` unless `write_retention_only` is set)
whose message named a usable device fact gets one `spudguard.gateway-device-context.v1` record,
carrying its projected `event_id`:

```json
{"schema":"spudguard.gateway-device-context.v1","id":"gdv-…sha256 of schema and event id…","event_id":"evt-…",
 "class":"403","client_mac":"02:00:00:aa:bb:0c","attached_now_name":"Switch-A","attached_now_port":"7",
 "network":"Guests","vlan":"20"}
```

Only the members the message carried are present (never an empty one); a message naming nothing gives no
record. Members: `client_mac`, `attached_now_name|mac|port`, `was_attached_name|mac|port`, `network`,
`vlan`, `radio_band`, `was_radio_band`. **"Attached now" and "was attached" are kept apart** (class 402
carries both). The hardware address is six colon-separated pairs, written lowercase, not multicast and
not all zero; names are the gateway's text, bounded, invisible characters replaced by U+FFFD and a cut
marked by one. Port and band are bounded text. VLAN is a decimal value in the range 0 through 4094.

**Which key is read, per event class** (one table, `DEVICE_MAPS` in `unifi.rs`; a key not listed is not
read, and a class not listed is counted as `device_class_unmapped`). A field is read as the client's only
where the class says which endpoint it describes: classes 400 to 404 (client connected, disconnected,
roamed) read `UNIFIclientMac`, where the client is attached now (`UNIFIconnectedToDevice*`, `UNIFIwifiBand`)
and where it was (`UNIFIlastConnectedToDevice*`, `UNIFIlastConnectedToWiFiBand`), and
`UNIFInetworkName` / `UNIFInetworkVlan` (not on 402); classes 200 and 203 read `UNIFIsrcClientMac` only.
Class 401 writes `UNIFIwifiBand` as `was_radio_band`, alongside the last attachment. Class 404 also
writes the last attachment, including its port. The validator enforces the same per-class field list.
The gateway's own `UNIFIdevice*` keys (classes 200, 510, 576) name the reporting device, never a client,
and are never read; neither is `UNIFIclientAlias` (display text that can hold anything) nor a firewall
block's destination. The names were taken from the gateway's own messages (names only, no values).

**Health.** Each gateway input reports `device_records`, `device_values_cleaned`,
`device_class_unmapped`, and the `present`, `absent` and `refused` key counts. `device_keys` totals
the keys across classes and `device_classes` gives the counts for each class. A refused record increments
`device_record_invalid`.

The receiver offers device records only after any written base events in the batch have been
appended and synced and the input cursor committed. The writer has a queue of 1,024 records. Its private health member
`device_output` reports `queued`, `appended` and `synced`, plus accepted losses
(`dropped_write_failed` and `dropped_shutdown`) and refused offers (`dropped_queue_full` and
`refused_unavailable`). Writer states are `starting`, `active`, `off` and `exited`. An off writer
reports its reason in `last_error`, including panics and shutdown timeouts. The device writer retries
I/O faults after 30 seconds. It counts a rotated prefix as synced only if publication of its
rotation name was confirmed. Reopen clears `last_error` and retains lifetime error and write counts.
Shutdown persists the base outputs, UDP times and health before waiting for the writer. Records still
outstanding at the deadline have unconfirmed durability. A consumer can deduplicate by record ID;
records for retention-only lifecycle classes (`400` to `404`) stand on their own when
`write_retention_only` is off, while records joined to a queued security event must require an
admitted base event.

Use a distinct device output name. The namespace check rejects equal paths and ancestor overlaps,
including rotation slots, temporary output names, recorded inputs, collector credentials,
certificates and the actual config path. `--check` refuses a conflicting configuration.
Startup switches the device output off on conflict and starts the required outputs.
The appender creates files with a `0640` mode request subject to umask. Existing files must be
owner-owned regular files with one link. Rotation follows the primary output's size and keep settings.
On reopen the appender repairs a partial tail. The file carries claims from the gateway for review.

### Live gateway raw archive (`unifi.raw_archive`)

```json
"unifi": { ..., "raw_archive": {"max_bytes": 536870912, "ceiling_bytes": 536870912, "max_age_days": 30} }
```

Omit the setting to leave the archive off. An empty object enables the defaults shown above. This
requires `unifi.udp`. The receiver offers each live datagram from a configured gateway address
before rate, size and CEF checks. Each JSON line contains `received_at`, `source_ip`, `raw_b64`
and `truncated`. The base64 field preserves the received bytes up to the existing raw size limit.
The collector can archive malformed and rate-limited gateway datagrams.

Provision `state_dir/gateway-raw` on a dedicated filesystem with independent capacity before
enabling. The directory must be owned by the service account with mode `0700`. Segment files use
`0600`. The receiver compares filesystem device IDs against its required paths and refuses
namespace conflicts and a shared filesystem. Two volumes can still share backing capacity
through a thin pool. Provision the archive on storage whose exhaustion leaves the receiver's
required volumes writable.

The archive uses a 128-record queue and retains at most 1,024 segments of up to 16 MiB each.
It removes the oldest segments under byte pressure and retires segments by creation age, including
during idle periods. `max_bytes` accepts 1 MiB to 16 GiB and `max_age_days` accepts 1 to 365 days.
The retained logical byte bound must fit within `ceiling_bytes`. `--check` prints
`raw_archive_max_retained_bytes`, and private health reports the same bound as
`raw_archive.max_retained_bytes`.

The writer verifies the published directory and open segment before confirming a flush. If either
is removed or replaced, the writer latches off with a reason in health until the service restarts.
The receiver and base file continue during an archive failure. Archive files hold raw device names
and addresses. Keep them private.

### Storage inventory and `MIDDLEWARE` audit (`truenas.collect.inventory`, `truenas.collect.middleware`)

Same servers, pinned TLS and read-only key as the collector; a second thread of `spud-feedsd`
(`feedsd-nas-extra`). Pass status: `truenas-extras.json` in the output directory; place and
counters: `truenas-extras-state.json` in the state directory.

```json
"collect": { "servers": [ ... ],
  "inventory":  { "output": "truenas-inventory.jsonl",  "interval_secs": 3600, "max_snapshot_pages": 64 },
  "middleware": { "output": "truenas-middleware.jsonl", "interval_secs": 300,  "max_catch_up_secs": 86400,
                  "own_login": { "username": "feeds-reader", "address": "192.0.2.10" } } }
```

`own_login` (optional; both members required) names the key's account and the collector's
address as the server records it (`ADDR`, `ADDR:PORT` or `[ADDR]:PORT`; compared in canonical
form, so IPv6 spellings match). The collector signs in every poll, so without it the audit file
fills with its own sign-ins. Only successful `AUTHENTICATION` rows with exactly that username
and that address are dropped, counted as `own_logins` next to `not_selected` in
`truenas-extras.json`; failed sign-ins, other accounts, the same account from any other address
and all method calls are kept. A username that is empty, has control characters or is over 128
characters, or holds a direction or other invisible character, or an address that does not parse, is
refused (`config_middleware_own_login_invalid`).
Leave it out to keep every sign-in.

Calls (each `select`s only the fields kept): `pool.query`, `alert.list`, `pool.snapshot.query`,
`pool.snapshottask.query`, `iscsi.global.sessions`, `smb.status` (`SESSIONS`), and `audit.query`
for `MIDDLEWARE` with `event in [AUTHENTICATION, METHOD_CALL]`. Kept method calls are a closed list
(`nas_extra::WATCHED_METHODS`); all other rows are counted (`not_selected`) and dropped in memory.
The key's account needs read access to pools, snapshots, snapshot tasks, alerts, iSCSI, SMB status
and the audit log (a read-only administrator role covers these).

Two of the requests have the shapes TrueNAS 25.10 needs (replay them as the key's account before
upgrading a server):

```json
"pool.snapshot.query": [[], {"extra":{"holds":true,"properties":["creation"]},"limit":64,"offset":64,
  "order_by":["name"],"select":["name","holds","properties"]}]
"audit.query": [{"services":["MIDDLEWARE"],
  "query-filters":[["message_timestamp",">=",START],["message_timestamp","<",END],["event","in",["AUTHENTICATION","METHOD_CALL"]]],
  "query-options":{"limit":200,"order_by":["message_timestamp","audit_id"],
    "select":["audit_id","message_timestamp","event","success","service","address","username",
              ["event_data.method","method"],["event_data.authorized","authorized"]]}}]
```

- **Snapshots.** `select` keeps whole top-level keys only: a dotted name such as
  `"properties.creation"` matches nothing and is silently dropped, and a labelled `[path, label]`
  entry is not supported for this call. `properties` is therefore selected whole, and
  `extra.properties: ["creation"]` makes the server fetch only `creation` into it. The first page
  has no `offset`. A row comes back as
  `{"name":"tank-a/share@auto-1","holds":{},"properties":{"creation":{"value":"Thu Jan  1  0:00 2026","rawvalue":"1767225600","parsed":{"$date":1767225600000},"source":"NONE"}}}`.
  `newest` is read from `rawvalue` (ZFS's raw form: Unix seconds as a decimal string; the server
  builds `parsed` from it as a UTC datetime), else `parsed` as `{"$date": milliseconds}`; the
  display `value` is never parsed.
- **`MIDDLEWARE` audit.** A value inside `event_data` must be asked for as `[path, label]` (a bare
  `"event_data.method"` is refused: "SELECT cannot be a JSONPath"), and the path must be named in
  the server's audit schema. Rows come back with `method` and `authorized` at the top level (both
  `null` on a sign-in) and no `event_data`; a row that still carries `event_data` or any other
  member is refused (`rows_refused`). A window with a refused row is not written and its place does
  not move: the poll ends with `last_error` `middleware_row_invalid`, and the next poll reads the
  same window again (each refusal is counted again). After 3 polls in a row refused at the same
  place, the window is passed: its readable rows are written and the refused rows are counted in
  `rows_skipped_unreadable` (`windows_skipped_unreadable` counts the windows). The inventory and
  the audit sign in on their own; after 3 `auth_failed` in a row they hold sign-ins the same way as
  the collector (`auth_hold_until`, `counters.auth_held_polls`, error `auth_held`). A rising
  `rows_refused` usually means the server's answer changed shape after an upgrade. The credential type cannot be asked for: the rows store it as
  `event_data.credentials.credentials`, which the schema check does not know ("column does not
  exist"), and selecting `event_data.credentials` would bring the credential's account, login id
  and key name with it. **`credential_type` is therefore always `null`** in this version.

**Errors.** A server's well-formed error answer leaves the connection open and is recorded as a
code, never its text: `rpc_error_<errno>` from the answer's `data.errname` (`rpc_error_einval`,
`rpc_error_eperm`, `rpc_error_eacces`, `rpc_error_enoent`, … see `nas_api::CODES`), else the
JSON-RPC code (`rpc_error_invalid_params`, `rpc_error_method_not_found`, …), else
`rpc_error_answer`. A part that fails that way is `null` with its code in `parts`, and the later
parts are still read on the same connection. A failure that ends the connection (a timeout, a
malformed answer) opens a fresh connection once per pass for the remaining parts
(`inventory_reopens` in the counters); if that also fails, the remaining parts are
`connection_lost`.

```json
{"schema":"spudguard.truenas-middleware.v1","id":"…sha256…","server":"store-a","audit_id":"00000000-0000-4000-8000-0000000000a1","time":1767225570,"event":"METHOD_CALL","success":true,"method":"pool.snapshot.delete","authorized":true,"credential_type":null,"username":"admin-a","address":"198.51.100.20"}
{"schema":"spudguard.truenas-inventory.v1","id":"…","server":"store-a","observed_at":1767225600,"pools":{"count":1,"truncated":false,"items":[{"name":"tank-a","status":"ONLINE","healthy":true,"size":1000,"free":400}]},"alerts":{…},"snapshots":{"total":65,"pages_truncated":false,"datasets_truncated":0,"datasets":[{"dataset":"tank-a/share","snapshots":65,"newest":1767225000,"held":1,"holds_unknown":0}]},"snapshot_tasks":{…},"iscsi_sessions":{…},"smb_sessions":null,"parts":{"smb_sessions":"rpc_error_eperm","pools":"ok",…}}
```

### Who held which address, and when (`controller.device_claims` in `dns-fetch.json`)

```json
"controller": { ..., "device_claims": {"file": "device-claims.json", "max_entries": 2048} }
```

Omit the setting to leave the claims file off. An empty object enables the defaults shown above.
Before enabling, create `device-claims` under the fetcher's `state_dir`, owned by the fetcher account
with mode `0700`. Keep every other configured path, including the actual `--config` file, outside
that directory. The fetcher checks directory identity before use and holds the directory descriptor
for reads, temporary files and atomic replacement. `--check` refuses conflicting paths. Symlinks and hard
links at the claims file itself are refused.

The same client-list GETs supply address, hardware address, client ID, connection time, name and
connection type. The fetcher writes `device-claims/device-claims.json` by default
(`spudguard.device-address-claims`, version 3, mode `0600`). The file is limited to 4 MiB and
`max_entries` (64 to 8192). Names carry their own last observation time at `name_at`. The latest
connection-type observation has its own `label_at`.

**Entries.** A held interval records one client ID, MAC and connection time for an address at each
retained poll from `first_seen` to `last_seen`. Multiple IDs or conflicting labels produce an
ambiguous interval with no attributed holder. The holder count applies to the last poll of that
interval. An address named in a row with a missing MAC or connection time is unresolved.

**Endpoints.** For a held interval, `not_seen_before` and `not_seen_after` are the times of the
immediately adjacent, complete and unambiguous polls that excluded that holder at the address.
A different sole holder may provide that exclusion. Adjacent ambiguous observations, incomplete rows
for the address and gaps in retained evidence leave the applicable endpoint empty. An open entry has
no end bracket. `gap_before` and `gap_after` mark the neighbouring observation when the endpoint
is unknown, including when `closed_by` is `ambiguous`.

**Continuity and retention.** The confirmed poll sequence must increase by exactly one and wall
time must strictly increase by at most 150 seconds. Failed, interrupted, repeated-time and backward-time
polls break continuity. A confirmed cycle leaves a single-use witness in the existing private
`fetch.lock` inode. The next claims-enabled cycle consumes it before a controller read.
With claims disabled, the fetcher ignores lock contents and clears the inventory checkpoint
when it saves the inventory. An interruption before that save can leave a prior checkpoint.
The controller read and required publications proceed when the optional checkpoint fails.
Legacy empty locks are accepted and start a new claims interval after upgrade.
The file retires the oldest closed entries first, then the stalest open entries. Refused admissions
or evicted open entries leave the retained poll incomplete and suppress negative start brackets
on the next poll.

**Publication.** `status.json` reports `not_published`, `durability_unconfirmed` or `published`
in `controller.device_claims.publication`. The middle state means rename succeeded and directory
sync failed. Snapshot counts appear in status only for a confirmed publication. The nested
`state` is `published` when confirmed, or `off` with `last_error` when the writer is unavailable.
The fetcher saves the required outputs and base health before trying the claims publication.
A visible unconfirmed snapshot breaks continuity on the next poll. A crash can leave an
owner-only temporary file in the dedicated directory.

Network and VLAN are omitted from the claims file and are carried in the device records when the gateway sends them.

### Gateway settings, daily (`gateway_settings` in `dns-fetch.json`)

Needs the `controller` block (same pinned TLS and key). Reads `GET /proxy/network/api/s/<site>/rest/portforward`,
`…/get/setting` and `…/rest/networkconf` (an allow-list of exactly these three). State:
`gateway-settings.json` in the fetcher's state directory; status in `status.json` (`gateway_settings`).

```json
"gateway_settings": { "output": "/var/lib/spud-dns-fetch-out/gateway-settings.jsonl", "site_name": "default", "interval_secs": 86400 }
```

```json
{"schema":"spudguard.gateway-settings.v1","kind":"settings","id":"…","site_name":"default","observed_at":1767225600,"forwards":[{"name":"game-a","enabled":true,"protocol":"tcp_udp","outside_port":"27015","inside_port":"27015","inside_address":"192.0.2.40","source":"any","interface":"wan"}],"upnp":false,"ips_mode":"ips","remote_management":null,"wan_ipv6":false,"wan_ipv6_modes":{"wan-a":"disabled"},"parts":{"portforward":"ok","setting":"ok","networkconf":"ok"}}
{"schema":"spudguard.gateway-settings.v1","kind":"change","id":"…","site_name":"default","observed_at":1767312000,"previous_observed_at":1767225600,"changes":[{"field":"upnp","old":false,"new":true}]}
```

`null` means the controller did not carry the field or the list could not be read; it is never a
change. **Unconfirmed:** whether the integration API key is accepted by these classic paths (if not,
each part reads `controller_http_unauthorized` and nothing else happens), and where remote
management lives (read from `super_cloudaccess.enabled` when present).

### DNS counters (`counters` in `dns-fetch.json`; `spud-dns-counters` on the DNS machine)

`spud-dns-counters --config /etc/spud-dns-counters.json --hour-start H` runs **on the DNS machine**,
reads the hour's rows (`timestamp, client_ip, qname, qtype`, for example from
`sqlite3 -readonly -json`) on standard input and prints one document of counts per client
address: long names, distinct parent zones (last two labels), text lookups, and list matches by
list id. The restricted export would run it for a new command `counters-v1` (request
`{"hour_start": H}`); that change to the DNS machine's forced command is not part of this crate.
The fetcher asks for each finished hour, refuses any document not of exactly that shape (no field
can hold a name), and appends it:

```json
{"long_name_threshold": 52, "max_clients": 256, "lists": [{"id": "list-a", "file": "/etc/spud-dns-counters/list-a.txt"}]}
"counters": { "output": "/var/lib/spud-dns-fetch-out/dns-counters.jsonl", "max_hours_per_run": 3 }
{"schema":"spudguard.dns-counters-record.v1","received_at":1767229500.0,"site_id":"site-a","counters":{"schema":"spudguard.dns-counters.v1","hour_start":1767225600,"long_name_threshold":52,"lists":["list-a"],"rows":5,"rows_refused":0,"rows_outside_hour":0,"rows_clients_dropped":0,"clients":[{"client":"192.0.2.10","queries":2,"long_names":1,"parent_zones":2,"parent_zones_capped":false,"txt":0,"list_matches":{"list-a":1}}]}}
```

## How to remove it

    systemctl stop spud-feedsd
    rm /etc/systemd/system/spud-feedsd.service; rm -r /etc/systemd/system/spud-feedsd.service.d
    systemctl daemon-reload
    rm /usr/local/libexec/spudguard/spud-feedsd /usr/local/share/doc/spudguard/FEEDSD-INSTALL.md
    rm -r /etc/spud-feeds /var/lib/spud-feeds; userdel spud-feeds
    # keep /var/lib/spud-feeds-out until the manager no longer follows it, then remove it

## Durability and limits

- **Order of writes:** lines are appended (one `write` each), the file is `fdatasync`ed, snapshots
  are replaced (temporary, fsync, rename, directory fsync), then the state file is saved the same
  way. A crash replays at most one batch, byte-identical: duplicates, never new events. An
  unfinished last line left by a crash is cut back at the next start (the manager never reads past
  an unfinished line).
- **Datagram numbers** are reserved 1,024 at a time and the reservation is saved before use, so no
  number is reused; a crash leaves a gap of unused numbers.
- **Rotation:** at `max_output_file_bytes` the file becomes `NAME.1` (up to `keep_rotated_files`).
  The manager's follower finishes a renamed file before moving on, so nothing is lost unless the
  manager falls more than one whole file behind. The manager admits at most ten new events per
  format in five minutes and pauses rather than skips; a chatty gateway can therefore leave it far
  behind. Size the files so one file holds more than the manager can fall behind.
- **Memory:** the program's own heap stays under 24 MiB (`memory_bound_bytes` in the health file):
  one 64 KiB datagram buffer, one input line at a time (at most 384 KiB, parsed in place), at most
  256 lines or 1 MiB of pending output per output, 4,096 remembered event ids per output, and one
  rate-limit entry per configured source. The collector adds one 64 KiB message and at most 200
  rows at a time, and at most 4,096 remembered row ids per server and service (under 4 MiB for two
  servers in the worst case). Measured on x86-64 (release build, 20,000 recorded
  gateway messages, one rotation): peak resident memory 6 MB in total. The unit's `MemoryMax=64M`
  is a ceiling. Processor use is one thread doing bounded work per step; idle, it wakes once per
  `poll_interval_ms`.
- **A bad state file stops the program** (`state_file_invalid`) instead of starting over, because
  starting over would reuse datagram numbers. Move it aside to start fresh on purpose.
- **The collector** connects only to configured addresses, one connection and one request at a
  time, with a deadline on every step and on the whole poll. Nothing a server sends names a file
  or grows memory without bound: messages are at most 64 KiB, answers at most 200 rows, queries at
  most `query_budget` per poll, notices at most 10 per request, control frames at most 32 per
  message.
- **UDP is unauthenticated: a source address can be forged.** The allowlist, the per-source rate
  limit and `IPAddressAllow=` limit who can reach the port; they do not prove who sent a message.
