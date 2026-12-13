# One-service releases

Putting sensors on machines, the certificate authority and site-file edits: see `FLEET.md`.

Keep immutable trees in `releases/<id>/`; id is the inventory SHA-256.
`current` is an absolute symlink to one tree. Every importing unit must use it:
`ExecStart=/opt/example/current/bin/service` (and list every importer as a role).
Owner-only state holds `receipts/`, `inventories/`, and detached signatures in
`release-signatures/<id>.json`. Receipts form a hash chain; keep the whole chain.

Synthetic configuration (replace these throwaway public keys before real use):
```toml
[release_approval]
mode = "pinned-keys"
[[trusted_release_signers]]
key_id = "example-admin"
class = "admin"
public_key = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1EaAAAABHNzaDo="
[[trusted_release_signers]]
key_id = "example-act"
class = "act"
public_key = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAID1AF8PoQ4lakrcKp00bfrycmCzPLsSWjMDNVfEq9GYMAAAABHNzaDo="
[paths]
releases_dir = "/opt/example/releases"
current_link = "/opt/example/current"
state_dir = "/var/lib/example/releases"
[promote]
settle_secs = 5
poll_interval_ms = 500
[[role]]
name = "service"
unit = "example.service"
user = "example"
rehearse = ["bin/service", "--rehearse-copy", "/var/lib/example/state"]
rehearse_timeout_secs = 60
[role.health]
file = "/var/lib/example/health.json"
records = 2
max_wait_secs = 180
time_field = "generated_at"
must_be_null = ["last_error"]
```

Host-method alternative (complete synthetic configuration; host must already be
qualified and enrolled using the executor's normal ceremony):
```toml
[release_approval]
mode = "host-method"
minimum_grade = "B-"
[paths]
releases_dir = "/opt/example/releases"
current_link = "/opt/example/current"
state_dir = "/var/lib/example/releases"
[[role]]
name = "service"
unit = "example.service"
user = "example"
```
Omitting that section while retaining pins preserves legacy pinned-keys behavior.
No configured mode and no pins refuses; there is no skip/none mode.
Switch modes by editing the trusted configuration and reviewing a dry run.
Retained pins never provide fallback after a host-method refusal.

```text
spudctl release stage --config /etc/example/spudctl.toml --source /opt/build --apply
spudctl release qualify --config /etc/example/spudctl.toml --release ID
spudctl release qualify --config /etc/example/spudctl.toml --release ID --apply
spudctl release promote --config /etc/example/spudctl.toml --release ID
spudctl release promote --config /etc/example/spudctl.toml --release ID --apply
spudctl release rollback --config /etc/example/spudctl.toml --apply
spudctl release rollback --config /etc/example/spudctl.toml --to OLDER_ID --apply
spudctl release rollback --config /etc/example/spudctl.toml --to OLDER_ID --skip rehearse --reason "TEXT" --apply
spudctl release verify --config /etc/example/spudctl.toml --release ID
spudctl release status --config /etc/example/spudctl.toml
```
ID is the builder's 64-character inventory SHA-256; compare it before approval.
Order: stage, qualify, then promote. Promote needs an applied `ok` qualify receipt
for exactly that ID, recorded after its stage receipt; the latest one counts.

Rollback. The fast path is one command: `rollback --apply` (or `--to` that same ID)
goes back to the release that was current immediately before this one, and runs
no qualify, rehearse or smoke check, because it ran here just before. Any other
`--to ID` must once have been switched to and accepted on this host (an `ok` or
`partial` promote, install or rollback receipt whose `final_target` is that tree);
a release whose promote was refused never ran and is refused here with
`rollback_target_unknown`. Such a rollback runs the promote checks: an applied
`ok` qualify receipt after staging, the rehearsal and the smoke check. To skip
one, name it and give a reason: `--skip qualify,rehearse,smoke` (any of them) and
`--reason TEXT` (1 to 500 bytes, no control or direction-changing characters).
The receipt records `fast_path`, `skipped_checks` and `skip_reason`. The tree
from before the first promotion has no ID and no qualify receipt; going back to
it other than by the fast path needs `--skip qualify` with a reason.

Qualification runs the release's own manifest, `qualify.manifest_path` (default
`qualification/test-manifest.json`) inside the tree, so the ID covers it. Strict
JSON, unknown keys refused; 1..=32 suites, 1..=4096 unique required IDs. An ID is
1..=128 of `[A-Za-z0-9._:/-]`; argv 1..=64 strings, no `%` or `$`; argv[0] is an
executable in the release or exactly one of `qualify.allowed_programs`.
```json
{"schema": "spudguard.qualify-manifest.v1",
 "required_tests": ["store.lock_preserved", "notify/batches::renderable"],
 "suites": [
  {"id": "unit", "argv": ["bin/qualify-unit", "--report"], "timeout_secs": 600, "required": true},
  {"id": "extra", "argv": ["/usr/bin/python3", "-B", "tests/extra.py"], "timeout_secs": 120, "required": false}]}
```
A suite's stdout is only its results: first line `spudguard.qualify-results.v1`,
then `pass ID`, `fail ID` or `skip ID` per line, each ending in a newline; logs go
to stderr. Unparseable output, nonzero exit, timeout or output over the cap fails
that suite. Qualification passes only if every required suite succeeds and every
required ID is reported `pass`, never anything else, by a suite that succeeded.
Missing, skipped, failed or conflicting IDs fail with a fixed reason; no waivers.
Each suite is a transient `systemd-run` service as `qualify.user`: no network,
no capabilities, read-only system and release, private sized /tmp and /var/tmp,
no /home, /var/lib, /var/log, /etc/spudguard, /etc/ssh or state_dir, and
MemoryMax, CPUQuota, TasksMax and RuntimeMaxSec from `[qualify]`. The tree is
re-hashed after every suite; any change fails. The receipt records manifest
digest, per-suite exit or unfinished reason, duration, output digests and sizes,
and per-ID outcomes. Output is kept in `state_dir/qualify-output/<sha256>` (0600),
never in receipts. Failures are recorded and never satisfy promote. Dry run
validates and prints the plan, runs nothing; `--apply` requires UID zero.
Qualification proves only that the declared checks passed on this exact tree in
this sandbox; it cannot prove the manifest's coverage or production behaviour.
Only `--apply` writes or changes units, and requires effective UID zero.
Dry run reports mode, method, grade and enrollment without requesting or consuming
approval. It simulates units; it cannot prove health or compatibility.

Pinned-keys uses the unchanged detached envelope array at
`state_dir/release-signatures/ID.json`: distinct Admin and Act SK Ed25519 signatures
over ID in the CODE namespace, both UP+UV. The owner signs on the key-holding
computer and places that public signature array on the host; no phone code is typed.
This protects builder provenance if the pinned keys remain trustworthy; legacy
signatures attest the inventory, not a fresh per-host deployment ceremony.

Host-method reads the executor's qualified configuration, node identity and active
credential custody. It first displays verb, inventory ID, previous inventory ID
(zero if no previous tree), and host. With Code per node, type the CURRENT six-digit
phone code and Enter. Terminal input has echo disabled; a nonterminal uses stdin.
Codes never come from argv, environment or a named file and never enter receipts.
The executor's durable TOTP counter journal and five-failure lockout are shared.
For signature methods, sign the printed fresh manifest digest using the displayed
namespace and write the envelope array to the same detached file, then press Enter
within 90 seconds. Two codes uses `sg-approver --sign approve FILE` on the isolated
approver with the printed manifest; codes are typed there, never on the node.
One/two hardware keys and computer SSH keys reuse executor pins and verification.
Passkeys remain unavailable in the menu; printed recovery codes cannot deploy.
`minimum_grade` uses the menu's ordered grades and release-promotion scope.
Receipts record method and grade, never codes. Wrong, old, mismatched or replayed
approval refuses before stopping units, with a fixed reason and receipt.
A fresh canonical manifest binds verb, release inventory, previous inventory,
executor node, random nonce and 90-second deadline. Exclusive executor nonce files
prevent replay; TOTP also consumes its counter across all executor operations.

A method whose secret lives on the same host proves the owner was present but
cannot protect against an attacker who already controls that host. Comparing the
release ID with the builder's output protects files in transit. Keep host custody,
configuration, clock and receipt chain trustworthy. Hardware is an optional upgrade.
Host-method verify checks inventory integrity, not builder signature provenance.
Rehearsal/smoke and bounded health acceptance remain required as configured;
keep backups and test compatibility before a maintenance window.
`approve_remediation_proposal` is the later remediation package's shared approval
entry point; no remediation execution is added here.
