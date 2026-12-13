# Manager live shadow: install contract

Apply this guide to a system you administer. Keep containment disabled. Review the [installation procedure](../../../docs/public/GETTING-STARTED.md) first.

## What it is

`spudd follow` reads one alert file as it grows and takes each alert through the same decisions as replay. Alerts that are not routine become shadow cases in its own state directory.

The supplied unit isolates the manager from IP networks and opens the alert file read-only. Model review and publication have separate settings and network requirements.

## What it needs

- A Linux host with systemd and glibc 2.39 or newer (Ubuntu 24.04 qualifies). A fully static build needs a musl C compiler.
- A fixed service account. Do not use `DynamicUser`: the state path then passes through a symbolic link, and the store refuses it (`symbolic_path_refused`).
- Read access to the alert file through one extra group.
- A site file. Without one nothing is treated as routine and every alert becomes a case.

## Install

Nothing is enabled or started by these steps until the last one.

1. Build: `cargo build -p spudd --release --locked`. Record the binary's SHA-256.
2. Copy the binary to `/usr/local/libexec/spudguard/spudd`, root-owned, mode 0755. Check the hash on the host.
3. Create the account: `useradd --system --no-create-home --shell /usr/sbin/nologin spudguard-shadow`.
4. Install `units/spudguard-shadow.service` to `/etc/systemd/system/`, root-owned, mode 0644.
5. Add a drop-in naming the group that can read the alert file, for example `SupplementaryGroups=wazuh`.
6. Create `/etc/spudguard-shadow/` owned by `spudguard-shadow`, mode 0700, holding:
   - `site.toml`, mode 0600, the private site file;
   - `source`, mode 0600, one line: `ALERT_FILE=/absolute/path/to/alerts.json`.
7. `systemctl daemon-reload`, then `systemctl start spudguard-shadow.service`. Enable it only after the checks below: `systemctl enable spudguard-shadow.service` makes it start at boot (`WantedBy=multi-user.target`), and `systemctl is-enabled spudguard-shadow.service` then prints `enabled`. Enabling creates one symbolic link, `/etc/systemd/system/multi-user.target.wants/spudguard-shadow.service`, pointing to `/etc/systemd/system/spudguard-shadow.service`; where a sensor watches that folder, announce it first with `spudd announce-change ... --link-target /etc/systemd/system/spudguard-shadow.service` in place of `--sha256`.

## Check

- `systemctl status spudguard-shadow.service` shows it running.
- `/var/lib/spudguard-shadow/shadow-manager-1/health.json` is rewritten about every 30 seconds. In it:
  - `publication`, `model` and `execution` are all `none`;
  - `source.bytes_behind` falls to 0 and stays near it;
  - `paused_polls` stays 0, and `last_error` and `last_upkeep_error` stay null;
  - `store_waits` may rise by a few when another program reads the state (a backup); `holding_batch` must not stay true, and `skipped_after_wait` and `counters.admission_errors` stay 0 or absent;
  - `cold.sealed_parts` starts to grow once 2,000 finished cases have been archived;
  - `counters.gaps` does not grow after the first start.
- The alert file's owner sees no change: same size growth, same permissions, no new writer.

## Remove

`systemctl disable --now spudguard-shadow.service`, then delete the unit, the drop-in and the binary. The state directory holds only shadow copies; keep it if the comparison data is still wanted.

## Known limits

- On first start it reads the whole current file. Alerts too old to page are recorded as `held_stale`.
- If the service is stopped while behind and the file is replaced before it restarts, the unread tail is skipped and recorded as a gap with the old file's identity and offset.
- Finished cases move to `shadow-archive.sqlite` after 6 hours and are sealed from there into parts of 2,000 cases under `archive-segments/`. The store takes 4,096 parts or 16 GiB, whichever comes first. Nothing is ever deleted, so when it is full, archiving stops, the hot queue fills and reading pauses; `health.json` shows this long before it happens.
- Sealing briefly stops reading, because one process does both.
- The memory and CPU ceilings in the unit are limits, not measurements.

## Optional separate stall checker

The manager unit keeps its private network. Install the separate
`spudguard-shadow-watch.service` and `.timer` under /etc/systemd/system.
The checker runs as the same fixed account, reads only health.json from the
manager directory, and stores its own 0600 state in /var/lib/spudguard-shadow-watch.
It never opens manager databases. Its state directory is created by systemd.
Do not overlap checker invocations (systemd serializes this oneshot).

Create /etc/spudguard-shadow/watch.json, account-owned, 0600, in the private
configuration directory. Synthetic shape (replace placeholders privately):

```json
{
  "notify": {
    "server": "https://notify.example.invalid",
    "topic_file": "/etc/spudguard-shadow/watch-topic"
  },
  "state_file": "/var/lib/spudguard-shadow-watch/state.json",
  "max_age_seconds": 180,
  "repeat_seconds": 21600,
  "max_bytes_behind": 16777216
}
```

The topic file must be owner-only; the existing publisher validates it. Optional
notify fields include token_file and ca_bundle (default system CA bundle).
Add an IPAddressAllow= drop-in for the notification host, plus the resolver if
needed; the shipped checker unit denies all IP egress until that is supplied.
Then daemon-reload and enable --now spudguard-shadow-watch.timer, after approval
for the actual host. Nothing in this repository installs or starts either unit.

Messages use the fixed title "SpudGuard shadow health", reason codes and numbers;
no alert text, paths or host labels are sent. Invalid/missing/unreadable health,
age over 180s, new pauses/gaps, 80% hot/cold usage trigger immediately.
Errors and excessive byte lag require two consecutive valid checks. A condition
still waiting for its second check prevents a premature recovery.
Each reason is suppressed for six hours; all-clear sends "recovered 1" once.
Counters that reset on manager restart establish a new baseline.
Exit 0 means the check ran, including an unhealthy result; config/state/publisher
failure exits nonzero. Failed publication is retried on the next timer run.
As with the outbox, a crash after provider acceptance but before saving local
state can duplicate a message; acceptance never proves phone delivery.

## Explicit live publication opt-in

Library LiveOptions defaults to Publication::RecordOnly. For a separately
authorized network-enabled process, `follow --publication-config /absolute/notify.json`
opts into the existing notify publisher (0600 config, same NotifyConfig shape as
the nested notify object above; TOML also supported). It reuses durable outbox
claims, leases, attempts, retry spacing and rate limits. SHADOW-LIVE remains the
sole live state kind. The supplied shadow unit remains unchanged and has
PrivateNetwork=yes.

Whose messages these are is one key in the site file:

```toml
[publication]
role = "live"   # "trial" is the default; absent: exactly the messages before
```

- `trial` (or no `[publication]` section): every message is titled
  `[shadow] SpudGuard review needed`, says it is a test and is sent at the test
  priority; cases from the gateway device, the storage servers' audit and the flow
  collector queue no message.
- `live`: every message is titled `SpudGuard: review needed`, with the text and
  priority `spud-notify` gives a real high or critical message (`high`); a new
  high or critical case from those three inputs queues a message under exactly the
  rules every other case has (fresh, high or critical by the manager's own fixed
  severity, the outbox's spacing, window budget and batching). The message holds the
  case reference, the severity and counts only. Under today's fixed tables the
  gateway's and the storage servers' events are never above medium, so in practice
  only the flow collector's high alerts send one.
- `follow` refuses to start with `publication_live_without_config` when the site
  says `live` and no `--publication-config` is given.
- Health says `publication_role` (`trial` or `live`); the Settings page lists
  `[publication] role`.
- Notifications already queued keep the form they were queued in: those queued
  under `trial` go out with the test text and priority (under the role's title)
  after a switch to `live`.

Health publication becomes "shadow_notify" only with an enabled transport;
notifications.sent, failed and rate_limited count publication requests since
process start, explicitly identified by counter_scope. Sent means provider
acceptance, never phone delivery. The durable outbox remains authoritative.

## Optional projected event files
Add to the private site TOML (omit these tables to disable):
```toml
[feeds.unifi]
path = "/var/lib/example/unifi.jsonl"
[feeds.truenas]
path = "/var/lib/example/truenas.jsonl"
endpoints = ["nas-a.example.test"]
```
Each line must be one projected native event; no receiver is opened.
Missing/empty NAS endpoints admit no endpoint. Restart follow to load changes.
Check `health.json.feeds`: state, bytes_behind, rejected, retention_only,
paused_polls, pause_reason and last_error. Missing files wait and are retried.
Position, gaps, counters and admission windows survive restart and live backup.

## Optional sensor records from the gateway

The manager can read the local export of `spudd gateway`. The minimal configuration below
retains evidence. Turning on case creation requires additional site policy. Notification delivery
also depends on the publication settings and transport. The input requires the following table
in the site file. Use absolute paths. Unknown keys are refused.

```toml
[feeds.agents]
path = "/var/lib/spudguard-gateway-export/export.jsonl"
ack  = "/var/lib/spudguard-shadow-ack/consumer-ack.json"
# max_records = 2000000      # optional; records kept before the input pauses
# max_bytes = 1073741824     # optional; store size before the input pauses (1 MiB to 64 GiB)
# silent_after_seconds = 900 # optional; a named device silent this long is reported (300 to 604800)
```

Set up the two exchange directories and drop-ins first, as in GATEWAY-INSTALL.md, "Consumer in
another account": the manager reads the gateway's export directory through its group and writes
only its own acknowledgement directory, so it needs the drop-in
`ReadWritePaths=/var/lib/spudguard-shadow-ack` and nothing else. Neither `path` nor `ack` may be
inside the manager's state directory.

Records go to `agent-evidence.sqlite` in the state directory, with the reading position in the
same transactions. Nothing in it is ever deleted: when it reaches `max_records` or `max_bytes`
the input pauses (`state` `store_full`), stops acknowledging, and the gateway and then the sensors
keep their data; raise the limit and restart. The live backup copies it and restore brings it
back. Removing the table leaves the store unused and the state otherwise as it was.

Check `health.json.feeds.agents`: `state` is `following`; `bytes_behind` and `files_behind`
fall to 0; `stored` grows; `rejected`, `sequence_gaps` and `gaps` stay empty or 0;
`acknowledgement.state` is `written`; `store.fill` stays well under 1. Check
`health.json.agent_devices`: every device the site names is listed, `silent_seconds` stays under
`silent_after_seconds`, and `health.failing_count` is 0.

## Optional operator console beside the manager
`spudd console --state /var/lib/spudguard-shadow/shadow-manager-1 --config /etc/spudguard-shadow/console.toml` reads the running state. Configure a loopback `bind` and a mode 0600 `token_file`.
The console runs separately. It reads manager stores and can write to its own session store, configured inboxes and explicitly enabled bridges. See [optional controls](../../../docs/public/CONFIGURATION.md).
The store layer refuses files owned by another account, so run it as the manager's account (`spudguard-shadow`) in its own unit, hardened like the backup unit, with no network but loopback. A separate account would need a reviewed read-only path; none is provided.
Like the backup unit it needs write access to the state path: a reader of the write-ahead-log follow store records a read mark in the manager's shared index file. Without it the Source page may show "unknown" (not tried against a read-only mount). `detect.sqlite` is never opened.
Check the freshness of the health record and the timestamp of the last update. Investigate stale or missing inputs.

## Optional operator console unit

Copy `units/spudguard-shadow-console.service` to `/etc/systemd/system/`, root-owned, mode 0644.
Create `/etc/spudguard-shadow/console.toml` (bind on loopback, mode-0600 `token_file`) as in the
section above. `systemctl daemon-reload`, then `systemctl start spudguard-shadow-console.service`
when you want it. The unit is `WantedBy=multi-user.target` but starts at boot only once enabled,
and nothing in the install enables it: `systemctl enable spudguard-shadow-console.service` if it
should come back after a reboot; `systemctl is-enabled spudguard-shadow-console.service` prints
`enabled` (or `disabled`). `systemctl disable --now` stops it and removes the boot link. Reach it
through a private connection as described in [Device access](../../../docs/public/DEVICE-ACCESS.md).

## Upgrade rehearsal and backup retention

Before rolling back, [rehearse restoring both stores](../../../docs/public/GETTING-STARTED.md#upgrading-and-going-back). An older
`spudd` may refuse the site file with a `[publication]` section (`site_config_parse`, unknown key).
Review incompatible keys and pause outbound delivery before starting an older
build. Check both the publication role and the notification backlog. Queued messages can
retain their previous content and priority. Reconcile queued requests on the restored
copy and confirm the recipient and test mode before resuming delivery.
Inspect any delivery gaps separately.

Before promoting a new `spudd` build, `spudd rehearse-upgrade --state DIR --site SITE --scratch DIR` copies live state into an empty private scratch directory, restores a shadow copy there, and polls it with the candidate binary (no extra inputs, no publication). Exit 0 only when counts match and health is clean. The daily backup unit runs `prune-backups --keep 14 --apply` after each snapshot so only two weeks of snapshot trees remain; sealed objects stay in `objects/` until referenced.
