# Offline execution contract

This implementation is a confined file transaction, not a live host executor.
`execution::{dry_run, apply, verify, recover, rollback}` are operator-facing library
entry points. `spudctl::remediation::ResponseAdmission` bridges the trusted
`Admission` boundary to `spud_response::admission::admit` and returns its exact
manifest. Its Context must come from the executor, including its durable
`spud_execd::journal::NonceJournal`; no command JSON supplies that context.
Never replace this with a serialized approval boolean, desk receipt, proposal
stamp or unsigned manifest. The existing
pipeline owns signature/presence checks, clock, protected inventory, current hold,
registry, identity and durable nonce consumption. This crate additionally checks
exact proposal/rehearsal/steps binding, expiry, and reruns PR1–18 with executor-owned
inputs. The public trait is a trusted boundary, just like TargetPolicy; test fakes
are not production authorization.

| Catalogue action | Confined effect / disposition |
| --- | --- |
| keep_quarantined | No filesystem effect; current signed Q2 hold must pass policy. Inverse is no change. Never releases. |
| remove_file | Exact allowed path, regular single-link file, digest/device/inode match, <=64 KiB. Save bytes, mode and identity for every step durably first. Rename original inode into private vault. Verify original absent and exact vault object present. Inverse renames original inode back, preserving metadata; refuses any conflicting new destination. |
| collect_evidence | A mixed remediation proposal still needs a human task. The [separate Preserve profile](../spud-execd/INSTALL-CONTRACT.md#stage-a4-offline-actions) runs a fixed read-only probe under an existing verified lease. File preimages are preserved independently. |
| disable_unit | Bound vendor unit: complete signed link/mask/alias inventory must match before effects; save unit bytes and link identities, rename enablement links into private vault, add /etc/systemd/system mask. Verify mask alone remains and unit inode/bytes unchanged. Inverse restores original symlink inodes. Requires independent exact-action qualification (default refuses). A local unit occupying the mask path refuses because masking would overwrite it. |
| remove_authorized_key | Executes only with signed whole-file digest, exact line digest (including newline), UID/GID/mode, a matching cited key fact, and the existing independently qualified protected-key inventory. Exactly one matching line is required. Save the original inode, write the remainder, verify bytes/metadata; inverse restores the original inode. Legacy unbound steps remain human tasks. |
| lock_local_account | Bound exact passwd/shadow entries (optional group/gshadow): validate whole-file and entry digests, preserve original shadow inode, prefix only the named account password field with !, install via private staging and rename. Verify exact bytes, owner and mode; inverse restores original inode. Root/UID <1000 refuse. Requires independent exact-action qualification, including protected/admin-account review (default refuses). |
| revert_config_from_baseline | Confined replacement adapter with signed current digest, artifact digest/length and UID/GID/mode. Requires the same cited outside-guest baseline fact and an independent TargetPolicy::qualify_file_action implementation (default refuses). Artifact comes from the private .spud-artifacts directory inside the stopped root, named by raw digest. Inverse restores original inode. Legacy steps remain human tasks. |
| kill_process | Human task: irreversible, requires a running guest. |
| reinstall_package_verified | Human task: no protected signed package cache/qualified maintainer-script execution. |
| apply_security_update | Human task: same package/cache and inverse qualification gap. |
| block_indicator | Human task: requires real network state and timed inverse. |
| restore_from_protected_backup | Human task: no real snapshot/backup adapter. |
| rebuild_from_template | Human task: no reversible qualified rebuild adapter. |
| deploy_reviewed_config | Same exact replacement/inverse and independent qualification requirements as revert_config_from_baseline. Artifact reference text is never content. |
| rotate_credential | Always human-only in catalogue; never a TypedAction. |

A mixed plan with any unsupported action is refused before mutation; dry_run returns
its human-task codes. Unsupported actions are not silently skipped or rewritten in
the signed proposal. Rehearsal and snapshot evidence requirements remain enforced by
policy; local file preimages do not stand in for S0/B0/B_pre/S1 or outside anchoring.
There is no package downloader/cache service, no network, shell, process spawning,
live service management, release or running-system path adapter.

`Action.file_binding` is optional and omitted when absent, preserving legacy proposal
digests. `producer::bind_file_actions` attaches independently collected exact
preconditions before re-sealing, resets the policy stamp to pending, and checks
correspondence to existing parameters and cited facts. This attachment API does
not collect new facts. `producer::bound_key_candidate` builds a key-removal
candidate from a unique implicated outside-guest key fact and the collected
whole-file precondition. `producer::bound_candidate` also builds config, unit and account candidates from unique matching outside-guest facts and collected bindings. Missing or ambiguous facts refuse. Candidates still need policy, rehearsal and signatures.

## Exact undo under an owner-approved hold

The optional `store` adapter handles one previously applied
`deploy_reviewed_config` or `revert_config_from_baseline` replacement.
It never runs a command, selects a new backup, restores an entire guest or
releases containment. The automatic fix class remains shadow-only.

Use an exclusively held, stopped tree. The root, private state directory
and every target parent must be executor-owned mode 0700 on one filesystem.
The path must pass the existing configuration allowlist. The current file
and original vault entry must be regular single-link files, each at most
64 KiB. The original inode, owner, group, mode and contents must match the
applied journal. No other writer may access this tree during the transaction.

1. Obtain the original successful `FixApplied` recovery receipt and its
   independently recorded digest, the canonical `Applied` journal digest,
   and the checked rehearsal with the independently observed target-state
   digest. Preserve these records outside the stopped tree. A checksum
   computed from an untrusted tree cannot establish provenance.
2. Use `Confined::inspect` and `exact_undo::dry_run` with the trusted time.
   The returned plan digest covers the case, target, containment, fix ID and
   digest, journal, proposal, rehearsal, target path and exact current and
   restore SHA-256 values. The inspection does not create state or consume
   approval.
3. Obtain a fresh v2 `RevertS1` approval for that Q2 hold. Set both
   `plan_digest` and `remediation.steps_digest` to the returned digest and
   `evidence_digest` to the recorded fix digest. The binding requires
   `offline_helper` and `revert_S1_under_hold`. Use `Confined::open` on
   the same tree. The trusted integration calls
   `exact_undo_fix(host, request, evidence, |plan| spud_execd::stage_a4::admit_undo(state, raw, approval, plan))`.
   Only trusted executor code supplies the admission callback. No request
   may supply a verifier or a clock.
4. Retain the returned receipt digest independently. Use
   `exact_undo::read_receipt` with that digest and the original admitted
   manifest digest to audit the saved record. The receipt records the
   before and after hashes and the commit time. It gives no guest health
   or release assurance.

The adapter persists the intent before replacing the file. It checks the
approval window, rehearsal, current bytes, vault bytes, pinned file identities
and directory custody again before the same-filesystem rename. The original
inode retains its metadata. After verifying the restored file, it syncs the
directories, records `RolledBack` and publishes a private no-clobber receipt.

For an interruption use `exact_undo::recover` with the original admission
digest from the independent nonce ledger. Recovery never renames a target.
If the replacement and vault are intact it archives the old intent and a
new attempt needs fresh approval. If the verified original inode is already
in place it can finish the journal and receipt. A recovered receipt marks
that fact and records the original action start time. Conflicts, including
a two-link publication left by an interruption, require inspection under
the hold. Preserve the journal, intent, vault, staging files and receipts.

## Durability and recovery

Confined takes an absolute, mode-0700 offline root; `/` is refused. It opens each
ancestor with Linux O_NOFOLLOW|O_DIRECTORY and pins directories by descriptor. All
target paths are relative to pinned descriptors through `/proc/self/fd`, never the
running system's absolute target paths. Symlinks, nonregular files, multi-link files,
denied paths and traversal are refused. A nonblocking open prevents special files
from hanging reads. The root must be exclusively owned with no concurrent guest or
untrusted writers: the state lock coordinates cooperating operators, not a hostile
same-UID process moving directories or files. Use only stopped restored trees.

State lives in `.spud-remediation` inside that root. A kernel file lock excludes
concurrent operators. Each before/after state is canonical JSON, bounded on read,
written create-new to a temporary file, fsynced, renamed and directory-fsynced. All
preimages are in the first durable journal, before any rename. Replacements move
the original to the vault first, create and
fsync replacement bytes/owner/mode in private state, then rename into place. An
interrupted staging file remains retained in terminal state; recovery does not
reuse it or admission. Target and vault
directories are both fsynced after each mutation/inverse. Unit link transactions save the complete set before effects, retain original symlink inodes in named vault entries, and recover each uncertain rename by checking both locations. Scans are bounded and never follow symlinks; unsupported link locations refuse. Recovery does not trust a
completion counter: it inspects original and vault identities for every step in
reverse. A crash after rename but before the completion write is therefore undoable.
An incomplete transaction is undone; a completed transaction is verified. Conflicts
fail closed, retaining evidence and the hold for an operator. The terminal journal
remains and prevents reuse of its state directory. Never delete it to retry approval;
new transactions need independent admission and retained prior evidence.

Local inode/digest postconditions are not guest health, boot, service or network
verification. Real S1 rollback, external V1–V8 checks, staged signed release, owner
presence, range qualification and protected package-cache provisioning remain owner
and integration work. No production deployment or authorization is implied.

## Operator driver and integration limit

`spudctl remediate dry-run ROOT PROPOSAL` strictly parses a private proposal and
lists every action, its preservation disposition, precondition code and human
tasks. It uses `Confined::inspect`, which creates no state or lock files and
refuses writes. This standalone inspection explicitly reports `not_admitted`
and `executor_context_required`; it is not a passing policy rehearsal.
`spudctl remediate verify ROOT`, `recover ROOT` and `rollback ROOT` operate only
on the root's durable journal. They never release containment.

`spudctl remediate apply --proposal PROPOSAL --context CONTEXT` runs real
signature admission, exact binding, PR1–18, evidence preservation, apply and verify.
Without a context it refuses. The context is strict bounded JSON, schema
`spudguard.confined-context.v1`, a single-link mode-0600 regular file owned by the
calling executor UID (root when invoked as root). Unknown/duplicate fields refuse.
The exact field schema is `spudctl/src/remediation_context.rs::ExecutorContext`.
It includes the absolute root and device/inode, independently collected target,
installed verified active registry/policy snapshots, current hold manifest and
containment time, protected target/key inventories, exact observed facts and
preservation digests, rehearsal receipt, target-state digest, primary events,
capacity/rollback/guardian state, caps snapshot, counters, freeze/implication state, approval and
manifest. Exact action digests in `qualified_actions` carry the owner's independent service/blast-radius qualification. They do not bypass any other rule. These are executor-owned observations, not proposal-derived defaults.
The owner must prepare them from independently verified evidence; file custody
is the trust boundary for the installed snapshots and observations. Copying
assertions from a proposal does not qualify a context.

The initial standalone profile pins an Ed25519 **test-class** public key. Existing
admission limits this profile to disposable/range targets. It never reports
hardware presence. Production hardware approval remains an integration task;
the library entry point continues to accept its existing real verifier.
The clock source must be `local_clock_boottime`: a fresh owner-custodied
wall/boot anchor is checked against local wall time, Linux CLOCK_BOOTTIME
(including suspend), and the kernel boot ID. Fresh reads use those same sources. The context expires within 60 seconds and must
also pass a fresh local wall-clock check; the owner must ensure clock trust.
Nonce records and updated caps are durable in the locked private transaction state directory. The initial caps snapshot must come from existing executor usage, not a fresh empty default.

A kernel lock on the pinned root directory is held for the whole operation,
in addition to the existing state lock. Symlink components and `/` refuse.
Recognizable mounted proc and running-systemd trees refuse. The owner must
assert `stopped_exclusive`: local checks cannot prove another namespace, remote
mount client or hostile same-UID process has no access. This command does not
stop guests or provide isolation against a malicious executor owner.

Tests exercise the signed CLI flow in a temporary tree, exact rollback, durable
replay refusal and missing/malformed/wrong-target/wrong-mode contexts, symlinked
roots and concurrent locks. Wrong-owner refusal is exercised when tests run as
root. No real host was used or qualified.

## Account database exception

The general path denial remains in `paths::DENIED`: generic file/config/removal
verbs cannot edit authentication databases. Only `Host::read_for` with
`LockLocalAccount` admits the four exact database names, and preparation requires
unique signed whole-file and named-entry digests, including passwd and shadow.
The only produced write is shadow's password field; no NSS, helper, process,
network lookup, group change, account deletion or database replacement proposal
is accepted. All other bytes and original metadata are preserved. Account
qualification remains mandatory because locking an admin/service identity can
remove owner access even inside an otherwise correctly restored tree.

The unit scanner includes reverse aliases and refuses mismatched inventories,
unreadable trees, over-budget scans, nonprivate roots and unsupported link
locations. This is a system-unit adapter. User unit layouts and a local unit
occupying its own mask path remain operator tasks. The latter needs an explicit
catalogue/contract decision: preserving that unit file at its original path and
replacing the same path with a mask cannot both be satisfied.

Unit candidates now sign `V1.masked+unit_unchanged+no_enablement_links`. Earlier
unit proposals claiming an absent unit do not match this catalogue and need a
new proposal/rehearsal/approval; their bytes and digests are not rewritten.
