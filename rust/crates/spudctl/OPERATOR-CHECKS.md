# Offline operator checks and producers

Eleven commands: six checks, two refreshes for a timer, and three offline producers (`backup-evidence-record`,
`posture-eval` and `intel-bundle`). Each reads what it is pointed at and
answers. None of them signs, approves, executes, releases or closes anything, changes a backup or a
case store, or uses the network. `backup-restore-drill` alone restores files, into an empty
directory given to it for that. The refreshes and producers replace only the private files their
`--output` or `--out-dir` names. Paths are absolute. The answer is plain English, or one canonical JSON document with `--json`.

```text
spudctl readiness-check --input FILE [--json] [--output-snapshot NEW_FILE]
spudctl recovery-check  --input FILE [--scenario CODE|auto] [--json] [--output-snapshot NEW_FILE]
spudctl canary-check    --config SENSOR_TOML [--json]
spudctl backup-posture-check --input FILE --max-backup-age-secs N --max-verify-age-secs N
                             --max-restore-age-secs N [--json] [--output-snapshot NEW_FILE]
spudctl backup-restore-drill --source BUNDLE_OR_SNAPSHOT_DIR --target-dir EMPTY_0700_DIR
                             --expected-digest SHA256 [--keep-restored] [--json]
                             [--output-evidence NEW_FILE]
spudctl case-custody-audit   --db FILE [--archive-dir DIR] [--segments-dir DIR] [--closing-db FILE]
                             [--baseline EARLIER_SNAPSHOT] [--json] [--output-snapshot NEW_FILE]
spudctl backup-posture-refresh --evidence-dir DIR --max-backup-age-secs N --max-verify-age-secs N
                             --max-restore-age-secs N --output FILE [--untrusted-clock] [--json]
spudctl case-retrospective-refresh --cases-db FILE --case ID --case ID [--case ID ...]
                             [--window-secs N] --output FILE [--json]
spudctl backup-evidence-record --backup-dir DIR (--target-id ID|--target-digest SHA256)
                             (--vault-id ID|--vault-digest SHA256) --writable-by-target yes|no|unknown
                             --shares-root-key yes|no|unknown --distinct-custody yes|no|unknown
                             [--verified yes|no|unknown] [--verified-independent yes|no|unknown]
                             [--restore-evidence FILE] --output FILE [--json]
spudctl posture-eval         --pack FILE --snapshot FILE --output FILE [--untrusted-clock] [--json]
spudctl intel-bundle         --input FILE --out-dir DIR --name STEM [--json]
```

| Exit | `readiness-check` | `recovery-check` | `canary-check` | `backup-posture-check` |
|---|---|---|---|---|
| 0 | allow for approval | fully recovered | valid (absent, disabled or enabled) | restore-proven, current, and in independent custody |
| 2 | not evaluated | not evaluated | refused | not evaluated |
| 3 | hold | contained, or incomplete | | missing, failed, unknown, stale, unverified, not restore-proven, or custody unknown |
| 4 | refuse | released, **credentials pending** | | verified or restore-proven **only in the target's own trust domain** |

| Exit | `backup-restore-drill` | `case-custody-audit` |
|---|---|---|
| 0 | the archive is the recorded one, it restored, and the restored databases are sound | no anomaly in the stores named |
| 2 | no drill: bad input, a refused source or target, or an error | not evaluated |
| 3 | the drill **failed** | an anomaly, or not everything could be read |

| Exit | `backup-posture-refresh` | `case-retrospective-refresh` |
|---|---|---|
| 0 | restore-proven, current, and in independent custody | the selected cases were compared in full |
| 2 | **not refreshed** | **not refreshed** |
| 3 | failed, missing, unknown, or **not independent** | incomplete: something could not be read, or a limit was hit |
| 4 | stale or degraded | |

Exit 2 also covers a snapshot or evidence that could not be written. After any other code of a
refresh, the snapshot is the new one.

An `--input` file is a regular, owner-only (`0600` or `0400`), single-link file in an owner-only
directory, at most 256 KiB (readiness, backup posture) or 512 KiB (recovery). Unknown members, duplicate keys
and fractions are refused.

`--output-snapshot` writes the canonical JSON answer to a new `0600` file in an existing
owner-only directory, whole or not at all. An existing file is never replaced
(`snapshot_exists`): remove the old one first. `--output-evidence` follows the same rules.

## Where the facts come from

The input states observations, which are taken as given: evidence receipts are not looked up,
and a recovery receipt's `recorded_digest` is the one in the file. Three things never come from
the input:

* the time. It is this host's clock, and only while the executor's time-sync marker
  (`/run/spudguard/timesync.json`) says it is synchronised. Without it, readiness refuses,
  nothing dated counts towards recovery, and no backup counts as current;
* the protected list. Where it is not available every target counts as protected, so readiness
  refuses;
* freshness limits. They are compiled in, except for backups, where the three `--max-*-age-secs`
  are the owner's policy: all are required, there is no default, and each is 1 second to 366 days.

So for `readiness-check`, `recovery-check` and both backup posture commands a 0 is only possible on a host
that has the marker and, for readiness, the protected list. A drill passes without the marker, but its
evidence then carries no time, and `backup-posture-check` will not count it as current.

## `readiness-check` input

`spudguard.readiness-input.v1`: the fields of `spud_response::preflight::PreflightRequest` and
`spud_response::readiness::ProposalRef`. OBS is
`{"status": ..., "evidence": {"id", "digest", "observed_at_secs", "source"} or null}` with status
`verified`, `stale`, `missing`, `unknown`, `unqualified`, `degraded` or `conflicted`. FACT is
`yes`, `no` or `not_supplied`.

```text
{"schema": "spudguard.readiness-input.v1",
 "proposal": {"case_id", "digest", "created_at_secs", "not_after_secs"},
 "action": "collect_evidence | block_address | restrict_guest | isolate_guest | ...",
 "target": {"name", "ipv4": []},
 "management": {"console": PATH, "break_glass": PATH},
     PATH = {"health": OBS, "shares_fate_with_target": FACT, "independence": OBS}
 "telemetry": {"manager": OBS, "sensor": OBS, "witness": OBS, "time_sync": OBS, "clock_offset_secs"},
 "recovery": {"rollback": GUARD, "lease_expiry": GUARD, "qualification": OBS, "evidence_custody": OBS},
     GUARD = {"present": FACT, "observation": OBS}
 "protected": {"target_protected": FACT,
     "inventory": {"state": "complete | partial | unknown | stale", "evidence",
         "dependents": [{"name", "ipv4": [], "relation": "hosted_on_target | depends_on_target",
                         "role": "ordinary | dns | ...", "protection": "protected | daily_use | ..."}]},
     "co_residency": {"coupled_to_protected_coresident": FACT, "coupled_to_host_service": FACT, "observation": OBS}}}
```

## `recovery-check` input

`spudguard.recovery-input.v1`: one remediation proposal and what was recorded about its
recovery. RECEIPT is `{"receipt": <spudguard.recovery-receipt.v1>, "recorded_digest": hex or null}`.

```text
{"schema": "spudguard.recovery-input.v1",
 "case_id", "proposal": <the proposal> or null, "incident_classes": ["credential_access", ...], "contained_since",
 "containment": {"state": "unknown"} or {"state": "contained"} or {"state": "released", "evidence": RECEIPT},
 "fix_applied": RECEIPT or null, "service_health": ..., "baseline": ..., "sensor_ack": ..., "blocking_tasks": ...,
 "credentials": {"<reference>": {"state": "unknown"} or {"state": "pending"}
     or {"state": "verified", "evidence": RECEIPT}
     or {"state": "not_required", "reason": "confirmed_authorized_test | no_credential_exposure", "evidence": RECEIPT}},
 "scenario_checks": {"<check>": RECEIPT}}   (optional, and only with --scenario)
```

`--scenario` also asks for what one kind of attack owes before it is over
(`spud_remediate::recovery::scenario_templates`). Without it, the answer is what it always was.

* `--scenario <code>` names one of the sixteen scenarios. Any other word is refused.
* `--scenario auto` takes every scenario that a rule in the proposal's `playbook.trigger_rules`
  leads to. If none does, or there is no proposal, the check is refused
  (`recovery_scenario_not_found`): it never guesses, and never answers as if nothing were owed.

The scenario's incident classes join those of the input. The text answer lists its checks, and until
each has a good receipt `blocking_tasks` is open and the answer is not 0. A receipt is of kind
`blocking_tasks_attested`, has the check's code as `subject`, and is from after the fix.
`backup_independently_verified` must come before the baseline restore. `sensor_reattested` must
come after the last credential rotation and before `persistence_audit_clean`.

With `--scenario`, the JSON answer is the checklist with three more members, and none changed:

```text
"scenario": <what --scenario was given>, "scenarios": [<each code it came to>, ...],
"scenario_checks": [{"check", "state": "verified | pending | unknown | failed", "problem": <code> or null}, ...]
```

They are not in the snapshot, nor in an answer without `--scenario`. Both keep the checklist's
schema: they say that `blocking_tasks` is open, not which check is. So hand on the snapshot, not
redirected output.

## `canary-check`

The sensor's own parser judges the file: the custody of the file, the limits (32 honeyfiles, 16
exclusions, 8 decoys, 16 known peers), where decoys listen (never a wildcard, public or
link-local address) and the honeyfile paths. A section that is switched off is held to the same
rules. No honeyfile is opened and no port is bound, so the custody of each honeyfile, whether a
port is free, and the sensor's sources are not checked.

## `backup-posture-check`

Input: `spudguard.backup-evidence.v1`, what the jobs recorded. ANSWER is `yes`, `no` or
`unknown`; OUTCOME is `passed`, `failed` or `unknown`; a time is unix seconds, or null when it is
not trusted. Targets and vaults are named by digest.

```text
{"schema": "spudguard.backup-evidence.v1",
 "targets": [{"target": sha256,
   "vaults": [{"vault": sha256, "writable_by_target": ANSWER, "shares_root_key": ANSWER, "distinct_custody": ANSWER}],
   "points": [{"vault": sha256, "archive": sha256 or null, "outcome": OUTCOME, "written_at", "hold": "none | held | unknown",
     "verification": {"archive": sha256, "independent": ANSWER, "outcome": OUTCOME, "at"} or null,
     "restore": {"archive": sha256, "disposable": ANSWER, "integrity": OUTCOME, "application": OUTCOME, "at"} or null}]}]}
```

The answer is `spud_backup::posture`'s `spudguard.backup-posture.v1`. A snapshot holds its exact
canonical bytes, which is what `BackupPosture::parse` reads back. Standard output ends in a
newline as well, so hand on the snapshot, not redirected output.

Read `overall_state` and `overall_trust_domain` together, and neither as the exit code.
`overall_state` is that of the newest backups. `overall_trust_domain` is that of any verified
backup, however old or weak. A current restore-proven backup beside the target and a stale copy
in an independent vault give `disposable_restore_proven` and `independent_custody`, and no copy
is both. That is exit 4. Per target, worst target first:

* 3, unless the latest backup is current and at least verified;
* 4, if it is in a vault the target's own root key controls (`not_independent_trust_domain`)
  and no copy in independent custody shows as much now;
* 3, if its custody is unknown, or it is verified and not restore-proven;
* 0 otherwise: the latest is restore-proven, so is a copy in independent custody, and every
  check of both is within the limits given.

With several targets 3 outranks 4, so a 3 does not say that custody is in order. The warning
about a vault in the target's own trust domain is printed whatever the exit code, 0 included.

Evidence and custody are what the input declares; nothing here authenticates them, and a target
the input leaves out is not missed. The `Limitations` at the end of every answer say the rest.

## `backup-restore-drill`

Restores one v1 archive into a directory made to be thrown away, and checks what comes out
(`spud_backup::restore_drill`). In order: the source's digest is compared with the recorded one;
its members are restored and compared with its manifest; every restored database passes SQLite's
`integrity_check` and SpudGuard's own checks; the source is read again and must be unchanged; what
was restored is removed. A 3 is a result: that archive did not restore.

* `--source` is an exported bundle or a received snapshot directory. It and its directory belong
  to this account alone. It is only read, and never opened as a database.
* `--expected-digest` is what the backup job recorded: of a bundle, the SHA-256 of the file; of a
  snapshot, that of its `manifest.json`. An archive with another digest fails the drill, and
  nothing is restored.
* `--target-dir` exists already, is empty and `0700`, and lies in another owner-only directory,
  outside the source. Anything else is refused and left alone, a directory that is absent included.
* `--keep-restored` leaves the files in `restored` under the target, for a look. Remove them:
  they are case evidence, and the next drill refuses a target that is not empty. A drill that is
  killed leaves them too.

A drill ends after 30 minutes, with a 2.

`--json` prints `spudguard.restore-drill.v1`. `source_unchanged` is null, and `restored_files` is
`none`, when the archive was not the recorded one. `--output-evidence` writes one recovery point, of
a failed drill too, as `spudguard.backup-evidence.v1`: the `evidence` member of the JSON answer.

### What the evidence does not say

**Custody stays `unknown`.** A drill cannot tell who can rewrite the vault, whose backup this is,
when it was made, whether its job ended well, or whether the drill is independent of that job. The
evidence says `unknown` (or null) for each, and its two names are placeholders. `backup-posture-check`
therefore answers 3 to it. Before it counts, a person who knows states, in that file or in the
combined input:

* `target` and `vault` (in `vaults` and in `points`): the digests of their real names. Two
  unnamed drills in one input are refused as the same target;
* `writable_by_target`, `shares_root_key` and `distinct_custody`;
* the run's `outcome`, `written_at` and `hold`, and `verification.independent`.

Nothing checks those statements.

## `case-custody-audit`

Is the stored case evidence all there, and unaltered (`spud_cases::custody_audit`)? `--db` is the
work queue (or a cold archive on its own). The others are the stores that belong to it:
`--archive-dir` is the directory with its `archive.sqlite`, `--segments-dir` the sealed segments,
`--closing-db` the closing ledger.

Databases are opened read-only, and held to the rules for an `--input` file above, without the size
limit. One that keeps a write-ahead log is refused: reading it would make files beside it. Nothing is
repaired, closed or reopened.

Read the answer in this order:

1. **NOT CHECKED.** A store that was not named is neither good nor bad, and a 0 says nothing
   about it. References into it are counted as not followed.
2. **Incomplete cases.** Preserved as they are, and listed. They are not anomalies and never
   change the exit code.
3. **Anomalies**: `digest_mismatches` (altered, or unreadable), `segment_gaps` (missing without
   trace), `dangling_refs` (a reference to nothing), `counter_regressions` (a total that fell, or is
   lower than the evidence proves) and `invalid_records`. Any of them is a 3.

`--baseline` is an earlier snapshot of the same queue. A failure counter that was set back does not
show without one. Nothing in the stores is keyed, so whoever can rewrite a store can rewrite its
digests too: keep the snapshots somewhere else.

A queue's writers have to wait while it is audited, so an audit stops after two minutes
(`deadline`, a 3). Audit a copy where you can: the files a drill kept are one, though a v1 backup
holds no segments and no closing ledger.

The answer is `spudguard.case-custody-audit.v1`. A snapshot holds its exact canonical bytes, which is
what `spud_cases::custody_audit::parse`, `--baseline` and any other reader of it accept; redirected
output ends in a newline as well and is refused. It holds codes, numbers, case ids and digests, and
no stored text. It is not written over a store's journal or among the segments
(`snapshot_in_store`).

## The refreshes

Each makes the file one console page shows, and replaces it on every run: in one step, `0600`, in an
existing owner-only directory. A reader sees the old snapshot or the new one, and a run that is
refused leaves the old one, whose age the page shows. (If only the very last step fails, syncing the
directory, the answer is a 2 and the new one is in place.) A symbolic link, a directory or a file
others can reach is refused, not replaced.

| Command | Page | Console setting that names `--output` |
|---|---|---|
| `backup-posture-refresh` | `/backups/posture` | `backup_posture_input` |
| `case-retrospective-refresh` | the related-cases card of a selected case | `retrospective_report` |

The snapshot is the report itself. `--json` prints a short summary, with the snapshot's SHA-256.

Everything read or written must belong to the account that runs the command, and the console reads
only files of its own account. So the timer runs as the console's account, and the evidence or the
queue must be that account's too.

To systemd any code but 0 is a failed unit. `SuccessExitStatus=3 4` makes only a run that did not
refresh one; leave it out to be told of a bad answer as well.

`/notifications/backlog` is refreshed by the manager's own program, because `spudctl` does not depend
on `spud-notify`:

```text
spudd notification-backlog-refresh --state SHADOW_MANAGER_STATE_DIR --output FILE
```

It reads the manager's outbox read-only while the manager runs, and replaces `--output` by the same
rules. `--output` may not lie in the state directory, or below it. The console setting that names it
is `notification_backlog_input`. Exit 0 is refreshed, and anything else is **not refreshed**, whatever
the backlog holds. No phone receipts are read, so the snapshot counts none as acknowledged by a handset.

### `backup-posture-refresh`

Judges every file of `--evidence-dir` together, as `backup-posture-check` judges its one. The
directory is owner-only and holds nothing but `.json` evidence, in the exact canonical bytes the
jobs write. One bad file refuses the run: what a file left out would have said could be the failure.
`--output` may not lie in the directory, or below it.

`--untrusted-clock` judges as on a host without the time-sync marker, so nothing counts as current:
the answer is a 3. It never makes a clock trusted.

**Its 3 and 4 are not those of `backup-posture-check`.** Per target, and the worst of all decides,
3 being worse than 4:

* 0 for what `backup-posture-check` answers 0 to;
* 4 if the latest backup is at worst stale, and so is some verified copy in independent custody:
  something is too old, or not restore-proven;
* 3 otherwise.

### `case-retrospective-refresh`

Says what the selected cases share (`spud_cases::retrospective`): a source address, an asset, a rule,
or observation times within `--window-secs` of each other (1 to 86400, and 900 unless given). 2 to
16 different cases, one `--case` each. Nothing but those is read, and a link merges no cases and
changes no verdict.

`--cases-db` is the live work queue, opened read-only. It is held to the rules of
`case-custody-audit`: owner-only, no symbolic link, no write-ahead log. `--output` may not lie in the
queue's directory, or below it.

A 3 means that a link which is not shown may still exist. The reasons are printed. These come up:

* `missing_case`, `archived_evidence_unavailable`: a case is not in the queue, or no longer;
* `evidence_unreadable`: its record is damaged or too large;
* `indicators_unavailable`: its record has no asset, as only a Wazuh alert's does.

Principals and file digests are not compared, because no record in a queue holds one. Asking for
them would make every answer a 3.

## The offline producers

| Exit | `backup-evidence-record` | `posture-eval` | `intel-bundle` |
|---|---|---|---|
| 0 | canonical `spudguard.backup-evidence.v1` written (`0600`) and verified | evaluated clean (`pass`, fresh evidence, no findings, trusted clock); canonical `spudguard.posture-pack.v1` written (`0600`) | canonical `<stem>.manifest` and `<stem>.data` written (`0600`) and accepted by `IntelEngine` |
| 2 | **refused**: bad input, missing or corrupt manifest, missing custody flags, unsafe path, or write failure | **refused**: bad input, untrusted clock without `--untrusted-clock`, secret-bearing input, unsafe path, or write failure | **refused**: bad stem, bad input, unsafe path, or rejected bundle |
| 3 | | evaluated with findings, stale or expired evidence, or `--untrusted-clock` (canonical report still written `0600`) | |

### `backup-evidence-record`

Reads `last-backup.json` and `snapshots/<snapshot>/manifest.json` from a `spudd backup-live --out`
directory read-only, verifies the manifest's self-digest, and atomically replaces `--output` (`0600`,
outside `--backup-dir`) with canonical `spudguard.backup-evidence.v1` bytes ready for
`backup-posture-refresh --evidence-dir`.

* Target and vault identities come from `--target-id` / `--target-digest` and `--vault-id` /
  `--vault-digest` (a 64-lowercase-hex value is used as a digest; any other valid label is hashed
  with SHA-256; zero digests and `backup-restore-drill`'s unstated placeholders are refused).
* Custody is never defaulted: `--writable-by-target`, `--shares-root-key` and `--distinct-custody`
  are all required (`yes|no|unknown`).
* `--verified` defaults to `unknown` (not recorded) and `--verified-independent` defaults to `no`.
  `--restore-evidence` optionally merges a canonical `spudguard.backup-evidence.v1` restore
  attestation matching the live manifest's exact `digest`, refusing any mismatch (note that
  `backup-restore-drill` currently targets v1 archives and coexists separately in `--evidence-dir`).
* `written_at` is recorded only when `/run/spudguard/timesync.json` qualifies the host clock.

### `posture-eval`

Evaluates an owner `spudguard.posture-pack.declared.v1` (`--pack`) against an observed
`spudguard.posture-pack.snapshot.v1` (`--snapshot`) via `spud_intel::posture_pack::PosturePack::evaluate`,
verifies the report parses back through `PostureReport::parse`, and atomically replaces `--output`
(`0600`) for the console's `/posture` page (`posture_pack_input`). Without `/run/spudguard/timesync.json`,
evaluation is refused unless `--untrusted-clock` is given, which degrades the exit code to `3`.

### `intel-bundle`

Reads a bounded owner-only JSON document (`metadata` and `records`, optionally carrying
`"schema": "spudguard.intel-bundle-input.v1"`) and writes `<stem>.data` and `<stem>.manifest` (`0600`)
into `--out-dir` (`0700`, no symlinks) via `spud_intel::bundle_writer::write_threat_brief_bundle`.
`--name` must match `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` (no `/`, `..` or `.`).
