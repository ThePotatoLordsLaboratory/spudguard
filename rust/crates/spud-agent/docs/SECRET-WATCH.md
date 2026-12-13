# Secret-path read watches

Status: implemented in the sensor (`src/secret_watch.rs`, hooked into the `audit_exec`
source). Not deployed, and not measured on a real host. Off unless configured.

## What it does

The kernel watches a short list of secret files (or folders) and writes an audit record
whenever one is opened for reading. The sensor reads those records from the audit log it
already follows and decides each one:

| Who opened it | What the sensor does |
|---|---|
| a declared reader (its program, and its effective uid when one is given) | counts it; no event of its own. A `secret_path_reads` summary carries the counts |
| a declared reader whose effective uid differs from its login uid or real uid | sends `uid_change` |
| any other program | sends `secret_path_touch`, reason `undeclared_reader` |
| anyone at all, for a decoy entry | sends `secret_path_touch`, reason `decoy` |
| a keyed record whose path cannot be placed on the list | sends `secret_path_touch`, reason `unresolved_path` |

The sensor never installs, changes or removes audit rules. Deployment does that.

## Audit rules deployment installs

There is one rule per listed path. Every rule carries the same key, `spud_secret` by
default (`key` in the settings):

```
-w /home/example/.ssh/id_ed25519 -p r -k spud_secret
-w /home/example/.ssh/id_rsa_old -p r -k spud_secret
-w /srv/example/tokens -p r -k spud_secret
```

Put these lines in a file under `/etc/audit/rules.d/`, for example
`/etc/audit/rules.d/60-spud-secret.rules`, and load them with `augenrules --load`.

- A watch on a folder covers the files inside it, at any depth.
- `-p r` reports opens for reading. That includes `O_RDWR` opens and reads of the
  folder listing. `stat` is not reported, so the sensor's own `stat` refresh does not
  trigger a watch.
- The watch follows the path by name. If a file is replaced (a rotated key), the
  kernel attaches the watch to the new file.
- `secret_watch::rule_lines` returns the same lines for any settings.

## Settings (`audit_exec` source)

```toml
[[sources]]
id = "audit"
kind = "audit_exec"
path = "/var/log/audit/audit.log"
detect = true                       # makes the touch and uid_change events alert-eligible

[sources.secret_watch]
key = "spud_secret"                 # default; letters, digits, _ and -; at most 31
summary_seconds = 3600              # default; 60 to 86400

[[sources.secret_watch.paths]]
label = "admin_key"                 # used in events and counters
path = "/home/example/.ssh/id_ed25519"
readers = [
  { exe = "/usr/bin/ssh", uid = 1000 },
  { exe = "/usr/bin/ssh-add" },     # any uid
]

[[sources.secret_watch.paths]]
label = "decoy_key"
path = "/home/example/.ssh/id_rsa_old"
decoy = true                        # takes no readers

[[sources.secret_watch.paths]]
label = "tokens"
path = "/srv/example/tokens"
folder = true                       # matches anything below it
readers = [{ exe = "/usr/local/bin/example-app" }]
```

Bounds:

- at most 16 paths, and 16 readers per path;
- paths and programs must be absolute, with no `..` part;
- labels and paths must be unique;
- a decoy can be neither a folder nor have readers.

A source that breaks a bound fails with `source_secret_watch`, and the other sources
still run.

The reader's `exe` is matched against what the kernel reports as `exe=`. For a script,
that is the interpreter (for example `/usr/bin/python3.12`). Declaring an interpreter
declares every script that runs under it, so list the real programs wherever you can.

## Placing a record on the list

Each `PATH` name is checked in this order:

1. If the name is relative, it is made absolute with the group's `CWD`.
2. The name is cleaned lexically (`.`, `..` and repeated `/` are removed).
3. A file entry matches its own path. A folder entry matches its own path and anything
   below it.
4. If no name matches, a file entry also matches by device and inode. The sensor takes
   these with `stat` at most once a minute. This step places a name that a program
   opened relative to another directory descriptor.

A keyed group that still does not match is sent as `unresolved_path`. It is never
counted, because an opener that cannot be placed is not taken as declared.

## Event shapes

All of these are `source = "audit"`.

`secret_path_touch` and `uid_change` (route `alert` with `detect = true`, otherwise
`retain_only`):

```json
{"kind":"secret_path_touch","reason":"undeclared_reader",
 "source_id":"audit","boot_id":"…","serial":"12","audit_time":"1700000000.123",
 "audit_key":"spud_secret",
 "watch":{"label":"admin_key","path":"/home/example/.ssh/id_ed25519","folder":false,"decoy":false},
 "matched_by":"name",
 "process":{"exe":"/usr/bin/cat","comm":"cat","uid":1000,"euid":1000,"auid":1000,"pid":501,"ppid":500,"ses":3,"tty":"pts0"},
 "uid_change":false,"suppressed_before":0,
 "arch":"c000003e","syscall":257,"success":true,"exit":3}
```

- `reason` is one of `undeclared_reader`, `decoy`, `unresolved_path` or
  `declared_reader` (the last one only with `kind = "uid_change"`).
- `matched_by` is `name`, `inode` or `none`.
- `watch` is `null` when the path is unresolved. Up to 4 `names` (as written, bounded)
  are then carried instead.

`secret_path_reads` (route `retain_only`) carries cumulative counts since the state was
created:

```json
{"kind":"secret_path_reads","source_id":"audit","boot_id":"…","cumulative":true,
 "watches":[{"label":"admin_key","decoy":false,"declared_reads":2,"suppressed":0,
             "readers":[{"exe":"/usr/bin/ssh","uid":1000,"reads":2}]}]}
```

The sensor sends a summary when the counts have changed and the last summary is at
least `summary_seconds` old. The first summary after a start goes out on the first
change. Because the counts are cumulative, the manager reads the difference between two
summaries, and a summary sent twice (once before and once after a restart) does no harm.

## Rate limits and counters

The limiter allows at most 5 events per (path, program, effective uid) in any
10 minutes. The rest are counted:

- the summary's `suppressed` field counts them per path;
- the next event of the same identity carries the count as `suppressed_before`;
- the counter `audit_secret_suppressed` keeps the total.

The limiter remembers 256 identities and drops the oldest first. It lives in memory, so
it starts again whenever the audit consumer is loaded again from the state. That happens
at a restart, and also when a collection does not commit or the tail refuses the kept
consumer. Each time, a few more events can be sent, never fewer. The audit consumer's existing limit of
32 events per collection still applies.

State counters:

- `audit_secret_declared`
- `audit_secret_reported`
- `audit_secret_uid_change`
- `audit_secret_suppressed`
- one per reader, `audit_secret_<source>_<label>_r<digest>`
- one per path, `audit_secret_<source>_<label>_suppressed`

The per-reader and per-path counters are the summary's durable counts. When a window is
read again after a restart, the sensor sends nothing twice and counts nothing twice. The
audit source's existing re-read rule handles this.

## The manager

`spud-ingest` reads three `data.kind` values on audit events as typed facts
(`agent_alert::typed`): `secret_path_touch`, `uid_change` and `secret_path_reads`. `spudd` makes
findings of the first two (`sg-secret-decoy-read-v1`, `sg-secret-path-touch-v1`,
`sg-secret-path-unresolved-v1`, `sg-uid-change-v1`); the hourly `secret_path_reads` summary stays
evidence. To a manager older than that they are ordinary audit events without the fields of an
assembled command (`record_types`, `executable`, `argv`).
