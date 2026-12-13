# Internal canaries: honeyfiles and decoy ports

Status: implemented in the sensor (`src/canary.rs`, `src/canary/decoy.rs`) and accepted by
the manager's intake (`spud-ingest`, `agent_alert/canary.rs`). Not measured on a real host: try
it on a test machine first. **Off
unless configured**: without `[canary]`, or without `enabled = true`, the sensor has no extra
thread, socket or descriptor.

A canary alert arrives at the manager as a typed record (decoder `spud-canary`). It opens a case
only where the site file sets `[detection] enable_internal_canary_alerts` (rule
`sg-internal-canary-v1`, `spud_detect::canary`); otherwise it is kept as evidence.

## Settings

```toml
[canary]
enabled = true                  # default false
audit_key = "spud_canary"       # the default; not a secret watch's key

[[canary.honeyfiles]]           # at most 32
id = "hf-1"                     # unique; letters, digits, _ and -
label = "old_notes"             # what events call it, in place of the path
path = "/srv/share/old-notes.txt"

[[canary.exclusions]]           # at most 16: programs expected to read a honeyfile
class = "backup"                # backup, indexer, antivirus, monitoring, maintenance,
exe = "/usr/bin/restic"         #   spud_agent, spud_rootwatch
uid = 0                         # optional: effective uid
[[canary.exclusions]]
class = "antivirus"
exe_prefix = "/opt/scanner/bin/"
comm = "scand"                  # optional: process name

[[canary.decoys]]               # at most 8
id = "port-1"
label = "old_admin"
bind = "192.0.2.5:2222"         # put a real internal address here; this one is refused

[[canary.known_peers]]          # at most 16: addresses expected to connect to a decoy
class = "monitoring"
ip = "192.0.2.9"                # put a real internal address here; this one is refused
```

A section that breaks a rule is refused whole, switched on or not: `canary_config`,
`canary_limit`, `canary_id`, `canary_path`, `canary_exclusion`, `canary_audit_key`,
`canary_decoy_bind`, `canary_decoy_multihomed`, `canary_known_peer`.

## Honeyfiles

The operator makes the file. It must hold nothing real: no credential, and no token anyone
else would accept. The sensor never creates, opens, reads, hashes or changes it.

It is armed only if it is a regular file of at most 64 KiB with one name and no symbolic link
on its path, and only root or the sensor's account can change it or a folder above it.
The sensor's account must be allowed to read it (inotify asks for that).

| What happens | Seen by | Sent as |
|---|---|---|
| read | audit only | `alert`; `retain_only` with `benign_excluded` for an excluded program |
| written, renamed, removed, replaced | inotify, and audit | `alert`, whoever did it |
| owner, mode or times changed | inotify | `retain_only` (programs that restore times do this) |
| the same | audit | `alert` |

inotify cannot say who did it, so it is never asked about reads. **Without the audit rules
below and an `audit_exec` source, reads are not seen at all.** Deployment installs one rule per
file; the sensor installs none:

```
-w /srv/share/old-notes.txt -p rwa -k spud_canary
```

An excluded program needs a full path (or a folder of programs): a process chooses its own
name, so a name alone proves nothing. Excluding an interpreter excludes every script it runs.
Folders anyone can write to are refused. The sensor itself (its program and pid) and the root
reader beside it (as root) are excluded already. Only reading is ever excluded.

## Decoy ports

A connection is accepted, its addresses noted, and it is closed at once. Nothing is read or
sent: no banner, protocol or shell, and it is never held open.

- Only an explicit loopback, RFC 1918, RFC 6598 (`100.64.0.0/10`) or `fc00::/7` address.
  Wildcard, public, link-local and IPv4-mapped addresses are refused, and checked again when
  the port is bound.
- Every port beyond loopback is on the same one address.
- A connection from a public address is reported, and that port closes until the next start
  (`canary_decoy_public_peer`).
- One thread; at most 64 accepts a second; at most 256 connections waiting for a turn.

## Bounds and faults

Honeyfiles: 5 events per file, touch, program and uid in ten minutes (a benign one: 1), 60 in
all. Decoys: 1 event per port and peer in a minute (`connections` says how many), 30 in all.
Benign events have a budget of their own, so they cannot use up the alerts'. What is held back
is counted (`canary_suppressed`) and told in the next event (`suppressed_before`).

A canary that cannot be armed does not stop the sensor: it is logged (`canary_not_armed`, with
the reason), latched (`canary_incomplete`) and tried again each minute.

## Events

`source = "canary"`, on the control lane. Exactly these members; a path or content is never
one of them.

`honeyfile_touch`: `canary_kind`, `canary_id`, `label`, `touch` (`open`, `attrib`, `other`,
`modify`, `rename`, `replaced`, `unlink`), `observer` (`audit`, `inotify`), `actor` (null, or
`exe`, `comm`, `pid`, `uid`, `euid`, `auid`), `success`, `benign_excluded`, `exclusion`,
`suppressed_before`, `occurrence`.

`decoy_port_connect`: `canary_kind`, `canary_id`, `label`, `srcip`, `srcport`, `dstip`,
`dstport`, `connections`, `benign_excluded`, `exclusion`, `suppressed_before`, `occurrence`.

The manager accepts exactly these, consistent with one another; anything else is evidence only
(`canary_shape`). A benign one is evidence only (`canary_benign_excluded`).
