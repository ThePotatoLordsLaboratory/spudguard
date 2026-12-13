# Bridge executor local install contract

Status: shared release bridge lease (Q1, Q2) dispatch; deployment remains unqualified. This contract grants no deployment authority.
No sample qualification pin is supplied. Synthetic dumps must never be installed
as qualification evidence. Rooted and explicit fresh-host transactions are delivered;
production deployment remains unqualified. Units are installed without enabling
or starting them. Live systemd sandbox qualification remains open.

Install the exact compiled `src/bridge_assets/static.nft` at
`/usr/local/lib/spudguard/bridge-static.nft`, root-owned, regular, single-link,
not group/world writable. Its raw SHA256 must equal `nft::STATIC_TEXT_SHA256`.
Static loading remains an independently approved installation operation; these
executors never install or recreate a table.

`/etc/spudguard/quarantine.json` is bounded strict integer-only JSON, root-owned,
regular, single-link, not group/world writable. Required keys (optional approval keys are listed below):

- `schema`: `spudguard.quarantine-config.v1`
- `node`: the exact kernel hostname, also present in the compiled armable nodes
- `state_root`: absolute pre-created service-owned 0700 directory
- `qualification`: absolute root-owned qualification JSON path
- `qualification_sha256`: SHA256 of that file's raw bytes

The qualification file has exactly these keys (plus the optional
`protected_sha256` and `response_site` described below):

- `schema`: `spudguard.bridge-qualification.v2`. A v1 file refuses with
  `qualification_requalification_required`; it binds no platform versions or
  receipt and is never upgraded in place.
- `node`: same local node
- `static_source_sha256`: compiled source SHA256 above
- `static_dump_sha256`: decoder-normalized static digest from independently
  captured, reviewed live node JSON for that exact source
- `nft_sha256`: installed `/usr/sbin/nft` raw executable digest
- `kernel_release`: exact `/proc/sys/kernel/osrelease` text without newline
- `cleanup_abi`: `spudguard.bridge-cleanup.v1`
- `receipt`: absolute path of the retained owner-controlled qualification receipt
  (normalized, at most 1024 printable bytes, no `.`/`..`/empty segments)
- `receipt_sha256`: SHA256 of that receipt's raw bytes
- `pve_manager_version`, `qemu_server_version` (ships `qm`), `systemd_version`:
  the exact installed Debian package versions the node was qualified on
  (1–64 bytes, first a digit, only `[0-9A-Za-z.+~:-]`; no whitespace or control bytes)

The file checksum binds all fields together. A root-local pin is not proof that
qualification happened: the installer must verify signed code/table releases,
qualification receipts and rollback readiness before writing it. Kernel, nft,
PVE, systemd or static source upgrades require fresh qualification.

Every load (verifier, applier, guardian, preflight, console cleanup, recovery
release, notifier) checks kernel/nft/source/node, the static source file and the
receipt as before and (`src/qualification.rs`):

- Versions: the fixed `/var/lib/dpkg/status` is read under the bounded
  trusted reader (no symlink parents, single link, not group/world writable)
  and must itself be root-owned (no test-namespace exception).
  `pve-manager`, `qemu-server` and `systemd` must each have exactly one stanza
  that is `install ok installed` or `hold ok installed`; a missing, duplicate,
  half-configured or unpacked package, or any non-`ok` stanza (for example
  `deinstall reinstreq config-files`), refuses (`qualification_version_unreadable`).
  Any difference from the pinned text refuses (`qualification_version_mismatch`)
  until re-qualification. This reads installed packages, not the running PID 1;
  a pending reboot after a systemd upgrade still needs the re-qualification step.
  When the version binding applies (`config::version_gate`):
  - refused before any work: `sg-verify --lease admit` (new activations,
    renewals), `unfreeze`, `confirm-documents`, `request-*`, `lease-status`,
    `trial-facts`, the other `recovery-*` verbs, `sg-apply --lease apply` and
    `reconcile`, `sg-guardian --guardian-health` (which revokes
    `guardian-ready.json` before probing, so admission stops) and every
    `--preflight`;
  - after the work: `sg-guardian --lease cycle` runs expiry, identity-drift and
    uncertain-completion cleanup first, then fails by the version code, so
    drift never traps an active lease but guardian health still turns red;
  - reported only (stderr warning, never a refusal): the root console paths
    `sg-apply --console-release` / `--console-breakglass-release-all` and
    `sg-verify --lease recovery-release`, which only remove saved members.
  Kernel, nft, static source, receipt and node checks are never skipped.
- Receipt: read through the trusted-config reader (root-owned, regular,
  single-link, no symlink leaf or parent, not group/world writable; missing
  `qualification_receipt_missing`, custody `qualification_receipt_custody`).
  Its raw SHA256 must equal `receipt_sha256` (forged or truncated bytes:
  `qualification_receipt_mismatch`). It is strict bounded JSON with exactly
  `schema` (`spudguard.bridge-qualification-receipt.v1`), `result`
  (`qualified`), `qualified_at` (Unix seconds, 2020-09-13 to 2100), `reviewer`
  (1–64 of `[A-Za-z0-9._-]`), `evidence_sha256`, the qualification's `node`,
  `static_source_sha256`, `static_dump_sha256`, `nft_sha256`, `kernel_release`,
  `cleanup_abi` and the three versions, plus `protected_sha256`/`response_site`
  exactly when the qualification has them (`qualification_receipt_invalid`).
  Each repeated field must equal the qualification's value
  (`qualification_receipt_mismatch`). The receipt does not prove the evidence it
  names; the owner-reviewed evidence bundle stays outside the node.

State directories `plans/` and `intents/` must already exist as service-owned
0700 directories. Keep one persistent `writer.lock` inode for every writer.
Private state files use 0600, exclusive create and file/directory fsync.
Separate verifier nonce/authority directories are also service-owned 0700.
Do not make verifier-private state writable by the courier or applier.

Write domains (`src/state_custody.rs`): the verifier domain is
`nonces/`, `authority/`, `totp/`, `documents/`, `confirmations/`,
`one-key-counters/`, `passkey-counters/`, `printed-recovery/`, `replacements/`;
the applier domain is `intents/`, `plans/`, `claims/` and, where the owner made
it, the circuit breaker's `breaker/`. The units mount the
other role's domain read-only (`ReadOnlyPaths=`): `spudguard-execd-net@` and
`spudguard-guardian` mount the verifier domain (`nonces`, `authority`,
`documents`, `confirmations` without `-`, so a missing one fails the unit);
`sg-verify@` and `spudguard-passkey-submit@` mount the applier domain (`intents`,
`plans` without `-`, `claims` and `breaker` with `-`). The internet-facing
`spudguard-notify.service` has `ReadWritePaths=/var/lib/spudguard/notifications`
only, so under `ProtectSystem=strict` both domains and the rest of the state
root are read-only to it. At run time, before any state is used:

- every role checks the tree: no symlink on the state root's path or at any
  domain directory, ancestors root- or service-owned and not group/world
  writable (sticky excepted), the state root and each domain directory 0700
  with the state root's owner and group (`verifier_state_custody`). `breaker/` is
  left out: the breaker checks its own directory and refuses containment
  (`breaker_dir_custody`), where a refusal here would also stop every expiry;
  `sg-verify --lease admit` and `--preflight` also require every verifier file
  to be a regular single-link 0600 file of that owner and group;
- a non-root sg-apply or sg-guardian refuses (`verifier_custody_not_separated`)
  if it can write any existing verifier directory, and (`verifier_state_custody`)
  if `nonces`, `authority`, `documents` or `confirmations` is missing; a non-root
  sg-verify refuses (`applier_custody_not_separated`) if it can write `intents`,
  `plans`, `claims` or `breaker`, and (`verifier_state_custody`) if `intents` or `plans` is
  missing; sg-notify refuses (`verifier_custody_not_separated`) if it can write
  any directory of either domain, and (`verifier_state_custody`) if any of those
  six required directories is missing. `breaker/` is required of nobody: a
  machine whose breaker is off has none;
- "cannot write" means a read-only mount (`EROFS`). Because all roles share the
  `sg-exec` UID, a permission refusal on a directory the process itself owns
  (for example mode `0500`) is not separation and counts as writable; a
  permission refusal counts as read-only only for a directory owned by another
  UID;
- verifier files scanned at admission and preflight must be `0600` or stricter
  (no execute, group/other or special bits).

Document confirmation and consumption records (`documents-<digest>`,
`one-key-documents-<digest>`, `two-code-documents-<digest>`,
`ssh-key-documents-<digest>`, `ssh-key-confirmation-consumed-<digest>`,
`passkey-documents-<digest>`) live only under the verifier's `confirmations/`
(created 0700 by the verifier on first confirmation if the installer has not).
`spudctl install-node` pre-creates `confirmations/` and `claims/`, and the four
optional method directories (`one-key-counters/`, `passkey-counters/`,
`printed-recovery/`, `replacements/`), as sg-exec 0700 retained on uninstall,
so the applier and guardian units (whose `confirmations` read-only mount has no
`-`) start and every read-only mount covers an existing directory. They are kept out of `documents/`,
whose serial journal holds only `{registry,policy}-<serial>`. Files at the old
root-level location are no longer read: after an upgrade, confirm the documents
again (and wait again if a document wait is set).

Claim markers moved from `authority/<digest>.claimed` to the applier's
`claims/<digest>.claimed` (created 0700 on first claim). A legacy marker in
`authority/` still counts as claimed; nothing is moved or deleted.

Limits: root operator sessions are outside the sandbox and are not write-
restricted. `caps/`, `audit/`, `writer.lock` and root-level tombstones stay in
the shared state root, writable by the verifier and the applier (not by the
notifier); `notifications/` is writable by all three. The optional `totp/`, counter,
recovery and replacement directories are covered only once they exist when a
service starts, so pre-create the ones the chosen method uses. This is source-level custody; the live mount
namespace behaviour is not yet qualified on a node.

All binaries support `--preflight` using the fixed config path. It scans the
intent journal and plans under the writer lock, refuses missing plans, and does
not execute nft or emit readiness. It may create the persistent lock file.

Executor journals have fixed lifetime sizes and are not yet rotated: `intents/`
1024, `plans/` 1024, `caps/` 4096, `documents/` 4096, `totp/` 16384, and 16384
each for `one-key-counters/`, `passkey-counters/`, `printed-recovery/` and
`audit/`. One lease uses about two intents and four caps snapshots, so a node
supports roughly 500 leases. `--preflight` prints one line per journal present,
`journal NAME used=N limit=M`, adds `WARNING` from 80 % and fails with the full
journal's code (`intent_capacity`, `caps_journal_capacity`, `serial_capacity`,
`totp_capacity`, `recovery_capacity`, `counter_capacity`, `audit_capacity`).
Each guardian cycle logs the lines at 80 % or more and, after doing its work,
fails by that code when a journal is full, so guardian health turns red.
`lease-status` prints all the lines. The guardian-ready marker is unchanged.
Release entrypoints (fixed config path; no caller-selected state root):

- `sg-verify --lease admit`: bounded stdin object with exactly `manifest` and
  `approval`; emits only the 40-byte local ticket. A lease longer than the
  ticket's 1800 seconds refuses (`lease_duration`) before any code, nonce or caps
  reservation is spent.
- `sg-apply --lease apply`: 40-byte ticket on stdin; activates, renews or performs
  signed release according to the custodied manifest.
- `sg-apply --lease reconcile`: verifies existing state without re-arming.
- `sg-guardian --lease cycle`: one expiry/identity cycle against saved authority.
  The guardian and `sg-apply --lease reconcile` read no current registry, policy,
  document confirmation or approval material: identity drift is checked against
  the target saved in the lease's plan, and expiry and cleanup use the plan and
  the original deadline. A staged, waiting or edited registry therefore cannot
  stop them. A pending recovery key replacement still pauses them (kernel expiry
  stays in force). `confirm-documents` refuses a registry that drops or changes
  the machine leased right now (`document_drops_leased_target`,
  `document_changes_leased_target`), before any code or signature is read.

Only one active bridge lease is supported by this composition: Q2 (isolate) or Q1
(restrict: Q2, and the target's registry-listed `q1_service_in` clients let in). Both take
the same approval, quotas, ticket, plan, guardian and breaker class. A Q1 lease runs 60 to 1800
seconds (`request-restrict TARGET_ID SECONDS`), and is renewed and released at Q1. All other
levels, layers, holds and manifest kinds refuse (`bridge_profile_unsupported`); allowances are
never amended here. Two limits of the qualified static table bound Q1:

- Its flow rules are TCP. A target that lists a client in another protocol is refused Q1
  (`bridge_service_protocol`) and can still be isolated.
- It takes an inbound flow only from the gateway's MAC, so only a client behind the gateway gets
  in. A target that lists one on its own segment (the /24 of any of its addresses) is refused Q1
  (`bridge_service_same_segment`) and can still be isolated.

A listed client is one machine of an internal network: not the first or the last address of one
wider than a /31, and not an unspecified, broadcast, multicast, loopback or link-local address.
Its port may not be 0, 53 or one of `registry::PROTECTED_MGMT_PORTS`. A registry that lists
another is refused whole (`registry_service_flows`).

An executor from before Q1 refuses a journal that holds a Q1 intent
(`bridge_profile_unsupported`), so it cannot be rolled back to on a node that has run one.

The optional `response_site` member `sensor_telemetry_port` keeps one more TCP port of the
`telemetry` address open to a leased target whose registry entry allows telemetry, at Q1 and Q2.
It may not be 0, 53 or one of `registry::PROTECTED_MGMT_PORTS` (22, 1514, 1515, 3128, 8006):
such a site is not accepted, and nothing is contained. Leave it
out for the allowances as they were. Change it only with no lease in force: it is in the saved
plan's digest. A lease in force across the change cannot be renewed (`renewal_plan_changed`,
refused before the approval is asked for and again before the ticket is claimed), and the guardian
clears it only at its end. A signed release and the console's remove it at any time: each removes
the members saved with the lease, whatever the site and the registry say by then. A saved plan
that is missing or damaged refuses the release (`recovery_read_failed`, `state_integrity`,
`cleanup_abi_unsupported`) with nothing changed. Test and release share admission,
caps, tickets, intent, plans, replay, nft and guardian operation code.

In the optional SK profile, additional required root-owned, regular, single-link, non-group/world-writable
files under `/etc/spudguard` (all parent paths reject symlinks):

- `allowed_signers`: strict SK policy, application `ssh:`, namespaces
  `manifest@spudguard` and `registry@spudguard`.
- `revoked_keys`: explicit revocation generation, empty permitted, missing refuses.
- `signers.json`: exact keys `keys`, `ssh_keygen_sha256`, `gateway_mac`. `keys`
  is a nonempty array of exact objects `id`, `principal`, `class`, `key_digest`;
  class uses the existing key-class spelling (`act`, `admin`, etc.); digest is
  raw canonical public-key-blob SHA256 (64 lowercase hex). Cross-role overlap
  and ambiguous pins refuse. The executable digest pins `/usr/bin/ssh-keygen`.
  Gateway MAC is the independently qualified local bridge gateway, never learned
  from unsigned carrier input.
- `registry.json`, `policy.json`: strict SignedDocument bodies with distinct
  admin and act SK Ed25519 UP+UV signatures. Pending changes wait 24 hours.

`documents/`, `caps/`, `authority/`, and `nonces/` must also be pre-created 0700
service-owned state directories. Append-only `documents/{registry,policy}-SERIAL`
files retain accepted digests under the same writer lock. Pending generations
are not accepted. Older serials, same-serial conflicts and torn records refuse.
Retain this directory across upgrades/restores; no automatic compaction exists.

Non-release admission/effects require the root-local synchronized-time marker at
`/run/spudguard/timesync.json`. The default producer is `sg-guardian --time-sync`; its installation remains unqualified. Signed release and
expired guardian cleanup do not require trusted time. The independent verifier
uses `/run/sg-verify` (service-owned 0700 scratch) and bounded fixed ssh-keygen.
No software SK authenticator or SK signer is present in release; TOTP is a separate configured approver.

Admission also requires root-owned `/run/spudguard/guardian-ready.json`, exactly
`qualification_sha256` (current qualification hash) and `checked_at` (Unix seconds,
age 0–5 seconds). Only qualified external service supervision may refresh this
attestation while guardian timer/service health is established. `sg-guardian --guardian-health` emits it only after bounded systemd health checks;
installed supervision remains a deployment gate.
A marker alone is not evidence of qualification. Freeze markers at both the
configured state root and the fixed executor freeze path inhibit admission.

Only an owner choosing the optional SK profile needs SK Ed25519 UP+UV keys and
co-signed registry/policy plus signed manifests. Free TOTP enrollment is the default.


Bridge cleanup from an operator session (effective UID 0, real TTY stdin
and stdout, including Proxmox browser Shell and SSH PTYs), without a TOTP code:

- `sg-apply --console-release <lease UUID>` resolves the activating Apply intent
  to its saved plan, tombstones that plan, then removes and confirms absence.
- `sg-apply --console-breakglass-release-all` freezes, tombstones every saved
  plan before any removal, attempts all plans, and retains recovery evidence.

Mask and stop every actor FIRST. There is no automatic
service-mask verification, operator terminal qualification, global-table fallback,
full receipt-chain signing or hold/hv/UniFi cleanup here. The operator-session
unfreeze path described below is implemented but not deployment-qualified.
These are incomplete bridge-only paths, not the full break-glass tool. Qualification
or decoder failure can block them; use the separately approved manual fallback.
Non-interactive courier requests, pipes and redirected output refuse. Root
interactive SSH PTYs qualify as operator sessions; this is not a human-identity check.

Recovery v2 freezes original member keys and cleanup ABI alongside the original
plan. Cleanup decodes only bounded typed keys/container names and renders destroy
statements; it never resolves the current allowance catalogue or adds members.
V1 still uses its old catalogue-dependent loader. Retain its matching signed
binary/catalogue for cleanup before upgrading; do not silently rewrite old plans.
Unsupported ABI, unknown files, torn intents and missing plans refuse startup.
Plans and tombstones remain on disk after cleanup. Shared dispatch reconstructs only completed effects from persisted authority,
intent and completion evidence and retains original deadlines. Missing completion
refuses rather than inferring ACTIVE. Released member ownership is retired;
renewals bind their replacement manifests. General recovery from every interrupted
multi-file write, privileged service separation and recovery qualification remain
open; never delete uncertain evidence to resume.

A failed activation or renewal that was undone settles by itself only when the
rollback is proven: the Rollback intent is durable, the engine's undo verified
absence, and a fresh readback still shows the members absent. The executor then
writes, in this order, a caps `end` snapshot, `{seq+1}.done` for the Rollback
intent and, last, `{seq}.done` for the effect intent; `sg-apply` answers
`activation_rolled_back` and the node can admit again. A crash before the last
write leaves the node fenced. Any rollback that is not proven also stays fenced
(`activation_unverified`), and no command clears a fence by hand yet. A fenced
node answers `effect_completion_uncertain`; `sg-verify --lease lease-status` on a
root terminal and the guardian log name the intent (`intents/N.intent`) and the
missing or unreadable `N.done`.

## Free approval profile (default)

`quarantine.json` optionally accepts `approver` (`totp` default, or `sk`,
`sk-one`, `two-codes`, `ssh-key`) and
`gateway_mac`. In TOTP mode gateway_mac replaces the signers.json network value;
allowed_signers, revoked_keys, signers.json and K-admin co-signatures are not
required. Unknown approver values refuse. No automatic fallback from SK exists.
See [approval methods and qualification limits](../../../docs/public/APPROVAL-METHODS.md).

Pre-create `state_root/totp` as 0700 verifier-writable private custody. Preserve
all `use-*`, `failure-*` and `failures-folded-*` files, and the
`confirmations/documents-<digest>` files, across upgrades. Once 64 wrong-code records are on disk, the oldest ones that are already
outside the 600-second lockout window are folded into one cumulative
`failures-folded-N` record (their count, newest time and a digest chain) and then
removed, so wrong codes inside the rate limit cannot fill `totp/` for good. A
folded record whose newest time is inside the window (a clock set back) locks phone
approval, so folding never shortens the five-guess lockout. A build older than
this change refuses phone approval when it finds a `failures-folded-*` file.
`documents-<digest>` files pin the registry/policy bodies as a pair and record the
confirmation time. The documents are active at confirmation unless
`document_wait_seconds` is set; the wait is optional and 0 by default (see
Document wait below).
The `documents/` serial journal continues to prevent rollback. Root-local document
files remain mandatory and structurally validated; TOTP confirms changes rather
than manufacturing hardware signatures. The internal auto-ed25519-shaped envelope
with key_id totp-custody is solely a private consumption-record reference: only
the selected TOTP custody verifier recognizes it, never the SK verifier. It does
not assert an Ed25519 signature or FIDO user presence.

Secret custody: `/etc/spudguard/totp.secret` contains exactly 20 raw random bytes,
published as root:sg-exec 0640 after app confirmation. All ancestors
must satisfy trusted-config custody. Give sg-verify read-only access and deny the
applier/courier/frontend access through the service sandbox. Enrollment requires
root interactive terminal input/output. First enrollment persists only after
a new app code confirms it. Replacement requires a current code, or --reset plus
the typed RESET SPUDGUARD TOTP phrase and durable audit/notification queueing; the
new secret still requires confirmation. See APPROVAL-SETUP.md for root authority
and lab-admin key limitations. Installer/service
separation and phone notification delivery remain qualification gates.


## Notification, unfreeze and node install (not an installation qualification)

`sg-notify --cycle` is a separate bounded evidence publisher with optional
Ed25519 seed and mandatory independent HMAC secret. It never runs in the release
or expiry path. Its outbox, source custody, configured ntfy ACL, curl runtime and
actual phone delivery still need qualification. See the drill
runbook for exact config paths, retry limits and proof limitations. No manifest
or lockfile dependency addition is required; free curl is the runtime transport.

`sg-verify --lease unfreeze` prompts for a bounded single JSON line containing
manifest/approval. It requires an Unfreeze manifest restricted to bridge Q2 lease
scope, configured TOTP verification and a root operator session. Independent saved-
member absence is required before clearing the local freeze. It audits the
transition, preserves tombstones and every journal, and never unmasks services.
A distinct fixed external freeze or uncertain/torn history refuses. This is not
qualification of the full break-glass/return-to-service drill.

`spudctl install-node [--dry-run]` emits the inventory. `--execute` requires
explicit absolute SPUDGUARD_INSTALL_ROOT and SPUDGUARD_INSTALL_SOURCE
payload trees, and a target passwd entry for sg-exec. Runner arms a dead-man
rollback, installs and checks all bytes/owners/modes; --commit verifies and
disarms, --rollback restores the pre-install file tree. Uninstall retains declared
evidence. Live-state upgrades refuse rather than replace the persistent lock
inode. Account provisioning, signed release/receipt validation, actor quiescence,
rooted service-manager targeting and production recovery remain deployment code
gates. The shared-account decision below supersedes the old separate-UID blocker.

Qualification v2 and receipt custody at install: the inventory
stages `qualification.json` and the retained receipt
`/etc/spudguard/qualification-receipt.json` both `root:sg-exec 0640`, retained
on uninstall; every sg-exec role can read them through the trusted reader
(root-owned, not group/world writable) and neither is world-readable, since
`response_site` is private site inventory. The installer never writes,
upgrades or signs a qualification or receipt. It parses the staged
`qualification.json` strictly (no BOM, duplicate key, float, NaN or lone
surrogate; `local_config_invalid`), refuses a v1 file
(`qualification_requalification_required`), fills `protected_sha256` from the
staged `protected.json` and `response_site` from `spudguard-site.toml` when
staged, and then refuses, with spud-execd's own codes, any pair a load here
would refuse for its key set, schema, cleanup ABI, digest/version/kernel/path
formats or receipt digest and content; the receipt must therefore repeat the
filled `protected_sha256` and `response_site`. Installer-only: `receipt` must be
the inventory path (`node_install_receipt_path`). These checks run in
`prepare`, before any snapshot or host write. spud-execd checks everything
again at every load, plus what the installer cannot: the static source file,
kernel, nft, node, installed package versions and the receipt's custody on
disk. `tests/stage_a4_install_agreement.rs` checks offline that both sides
decide the same synthetic pairs alike and that the inventory matches the
custody, state domains and units above; `tests/netns/host-install.py` installs
the synthetic pair from `tests/netns/qualification_pair.py` (checked offline by
`qualification_pair_test.py`). Neither is qualification evidence.

Installation never stages the preview units `spudguard-passkey-submit.socket`,
`spudguard-passkey-submit@.service` or `spudguard-approval.service` (see the
passkey frontend preview below), nor the approver host's
`spudguard-approver.service`. No unit is enabled or started by install-node.


## Supervision source contract

`sg-guardian --lan-time` and `--guardian-health` take no other arguments and
require effective UID 0. Pre-create root-owned, non-writable-by-others
`/run/spudguard`. Both use one persistent `supervision.lock`, revoke the old
marker before probing, publish via fsynced pending file/rename/directory fsync,
and leave no valid old marker on an observation failure. Markers are root-owned
0644 so admission can read them; markers contain no secrets.

LAN time needs a trusted root-owned `/etc/spudguard/lan-time-source` containing
one independently qualified literal LAN IP, and `/usr/bin/chronyc`. The fixed
numeric CSV sources/tracking probes use only `/run/chrony/chronyd.sock` (no
network fallback), and each has 1s/16KiB bounds, no inherited
environment, and kill/reap on timeout. Selected source and tracking address must
both match the pin. Refclock/local source, loss of synchronization, nonfinite or
excessive offset/root-distance error, future/stale reference time and unknown CSV
layouts refuse. No chrony installation or configuration is performed. CSV field
layout was reviewed against the upstream chrony client report contract:
https://github.com/mlichvar/chrony/blob/master/client.c (tracking/sources).
No upstream implementation was copied. Actual installed-version parity remains
unqualified.

Guardian health reads only fixed `systemctl show` properties. Timer ActiveState
must be active; service Result must be success, ExecMainCode must be CLD_EXITED
(1), status 0, and its nonzero boot-relative exit timestamp no more than 5s old.
The marker binds the locally validated qualification digest. A reconciled idle
guardian cycle now succeeds; missing completion/torn evidence continues to refuse.
The marker does not turn that refusal into cleanup or grant qualification.

`units/` contains three service/timer pairs: guardian cycle, guardian health and
LAN time. These are source artifacts, with filesystem hardening and bounded
capability sets, and deliberately are not a complete deployable node unit set.
Guardian uses CAP_NET_ADMIN; observers use an empty bounding set. Verifier-only
custody is now expressed by the `ReadOnlyPaths=` write domains (above). An installer must create runtime/state directories, qualify
chrony access under ProtectSystem and systemd bus access, install the complete
privilege split, then verify cadence under load. Do not enable these source units
as a workaround for the installer gate. Expiry and signed release do not invoke
these observation entry points or require their trusted-time decision.

## Privilege model decision (2026-11-04)

The first release uses one service account, `sg-exec`, with one shared private state root. Roles are separated by systemd sandboxing, not by separate UIDs:

| Role | Capabilities | Network | TOTP secret |
|---|---|---|---|
| sg-verify | none (`CapabilityBoundingSet=` empty) | `PrivateNetwork=yes` | readable |
| sg-apply | `CAP_NET_ADMIN` only | host (needed for nft) | hidden (`InaccessiblePaths=`) |
| sg-guardian | `CAP_NET_ADMIN` only | host (needed for nft) | hidden |
| sg-notify | none | outbound only | hidden; writes only `notifications/` |

Why: a compromised verifier could already admit, since it is the trust root, and a compromised applier already holds the firewall capability. The properties that matter are that the applier cannot read the secret and the verifier cannot touch nft; a mount namespace and capability sets enforce both.

Proxmox keeps guest configs as `0640 root:www-data`, so the verifier, applier and guardian need `www-data` to read them. That group can also read the web TLS key and CSRF key under `/etc/pve`. These units therefore mount an empty read-only tmpfs over `/etc/pve` and bind back only `/etc/pve/nodes/%l/qemu-server`. Keep all three lines together. `%l` must match the configured Proxmox node name. The `-` prefix means a missing source gives `identity_read_failed` instead of a failed unit, and the guardian treats that as unreadable, not as drift.

Limits: all roles share a UID and state. The verifier and applier write domains are read-only to each other (see Write domains above), so a compromised applier can no longer forge authority, nonces, TOTP use records or document serials; it can still write the shared files listed there. Roles need `NoNewPrivileges=yes`, `ProtectProc=invisible` and non-dumpable processes so one cannot inspect another. Separate UIDs with `custody_ipc` (implemented, unwired) remain a later upgrade.


### Source wiring

The four lease/notification actors use sg-exec and the table above. All disable
process dumps before dispatch, use NoNewPrivileges and ProtectProc=invisible.
Verifier/applier use Accept=yes filesystem Unix sockets and template services
with StandardInput/Output=socket. systemd passes an already accepted stream, so
PrivateNetwork on the verifier does not require a host-network listener inside
its namespace. Notification denies explicit socket binds and has no capabilities.
The root-only time/health observer adapters are now included in the inventory.
Live runtime marker custody and service-manager qualification remain open.
This is not a claim of installed systemd sandbox qualification.


## Runtime protected inventory

Install `/etc/spudguard/protected.json` as a root-owned, regular, single-link
file readable by sg-exec (0640 root:sg-exec). Private source inventory belongs
outside the public source tree. The qualification contains `protected_sha256`
(raw file bytes) and `response_site` (the `[response]` projection of the private
site TOML). Its digest remains pinned by quarantine.json. The rooted installer
projects the optional payload `etc/spudguard/spudguard-site.toml` and computes
both pins; it never discovers inventory from a host or network.

Each protected-list load checks bounded size, descriptor custody, strict JSON
and its byte digest. Any failure makes every target ineligible. Qualification
without a configured response site arms no nodes. Gateway shapes, loopback,
link-local and unsupported asset classes remain generic compiled restrictions.
Eligibility requires both a signed registry entry and absence from protection;
unknown inventory identities also refuse. Signed release bypasses eligibility
checks, and v2 expiry/cleanup renders original saved members independently of
the current protected list. Retain legacy v1 cleanup's matching binary as before.

## Target parity, time and migration

The free default uses `sg-guardian --time-sync`: chrony selected network source
and tracking must agree, report Normal synchronization, stratum 1–15, error
below one second and a reference no older than 24h and not in the future.
Any literal source address is accepted, including public NTP. If chrony cannot
establish trust, systemd-timesyncd may establish it using NTPSynchronized=yes
and its typed NTPMessage D-Bus tuple, valid server mode/stratum/leap state,
non-spike sample, packet count, measured offset, network delay, root distance
and jitter bounds. The destination timestamp retains sample age. Unknown
layouts refuse. No daemon installation, configuration or network NTP query is
performed by the observer. Commands are fixed, local, bounded and reaped.
Tuple semantics follow systemd v257 timesyncd-bus.c:
https://github.com/systemd/systemd/blob/v257/src/timesync/timesyncd-bus.c
Live installed-version observation/custody still needs qualification.

Strict source pinning remains explicit: select `sg-guardian --lan-time` in the
observer unit and supply the trusted `/etc/spudguard/lan-time-source` pin per
"Supervision source contract" above. No fallback exists in that mode. The shipped observer unit now selects
`--time-sync`; its historical filename is retained. The executor accepts either
marker source; the root-owned producer/unit chooses strictness. Missing markers,
unsynchronized, excessive-error, stale or future observations refuse admission.
Kernel element expiry, guardian expiry and signed release never need time trust.

Install execution now checks both `defense-response-guardian.timer` and its
service through the Runner before snapshot, dead-man arming or payload changes.
Both must be inactive with no remaining tasks/PID; unknown observations refuse.
There is no active-timer override. Explicit owner-approved retirement first
requires absence of every old lease, then disable/stop and mask the old timer
and stop/mask its service, retaining old evidence. Runbook migration steps are
mandatory. This check observes the same service manager as the rooted install's
existing dead-man/reload boundary; service-manager targeting of a production
root remains unqualified. Dry-run inventory and rollback do not retire actors.

Real 1.1.3 lease/member JSON matches the supported 1.1.7 timed-value/verdict
shape. Packet-created meter elements have the same val/expires/limit form;
1.1.3 omits set count, while 1.1.7 emits it. Absence is accepted; when present
count must exactly match decoded elements. Handles and capture-specific order
are not version equivalence evidence: qualification pins remain capture-bound.
No arbitrary element or functional-field shapes are accepted.

## Real-host install contract (supersedes rooted-only inventory notes above)

The default mode still refuses `/`. Real-host mode requires both
`SPUDGUARD_INSTALL_MODE=fresh-real-host-v1` and `SPUDGUARD_INSTALL_ROOT=/`.
This mode is fresh-install only. Every inventory destination must be absent.
Payload directories mirror the inventory paths printed by install-node.
TOTP and notification secrets are not payload entries. They are created locally
later and retained on uninstall. No installed unit is enabled or started.
The guardian-health and historical lan-time service/timer pairs are included.
The latter executes --time-sync and supports public chrony sources. Strict LAN
pinning requires an explicit reviewed unit change to --lan-time.

The host transaction records required ancestor directories as well as inventory
files under /var/lib/spudguard-install-transaction, outside its deletion set.
It never snapshots or traverses the host tree recursively. The installer also creates the inventory writer.lock with its fixed header, so
preflight does not leave an unrecorded file during the rollback window. Each creation is
journaled, synced and fingerprinted by inode, owner, mode and file bytes.
Rollback validates every recorded path before removing anything. Changed files,
uncertain writes or an unrecorded sibling in a created directory refuse rollback
and retain the record for review. It never deletes that sibling. Pre-existing
parents and unrelated files are untouched. Keep the payload until commit or
rollback. The runner arms the same explicit mode in its 120-second dead-man argv.
Commit is a separate command. Host uninstall is deliberately unsupported; it
requires a reviewed evidence-preserving removal plan. Rooted uninstall remains.

Root state access accepts only root or the uniquely resolved local sg-exec UID.
New root-written private state inherits a validated service-owned 0700 parent.
The audit directory follows that rule too. Service execution needs no broader
read permissions or capabilities. Existing root-owned 0600 state from a previous
broken setup needs explicit owner review; no automatic chown repair is offered.

`sg-verify --static-digest` reads bounded nft JSON on stdin, invokes the production
decoder and prints only its normalized static digest. It needs no privilege,
configuration or secret and invokes no nft command. Precompute using the node's
nft/kernel in a throwaway network namespace. Pin it before enrollment. Confirm
against the host table after loading. The production nft runner dumps and checks
the pin before its first activation submission. A missing table or mismatch
refuses; no executor creates a table. Admission alone is not activation.

To replace a retained pin, first stop/mask all actors, establish no active lease,
retain the prior qualification/config and evidence, and qualify the replacement
source/kernel/nft dump in a namespace. Update static_dump_sha256 and the reviewed
receipt in qualification.json using a same-directory root-owned pending file and
rename. Recompute quarantine.json's qualification_sha256 from those exact bytes
and replace it likewise. The intermediate mismatch refuses. Never delete state,
change an existing lease's authority, or derive a trusted pin from courier input.
Re-run preflight and repeat the empty-table rollback and pin checks in the runbook.

Console release tombstones every Apply/Change plan in the selected lease lineage.
Startup still validates all history and rejects overlapping live ownership. A
validated last-plan cleanup tombstone retires ownership before a later lease.
No plan, intent, replay counter or completion evidence is removed.

Unfreeze is an operator control, with a bounded lease-shaped manifest and the
existing time/readiness checks. Its fully admitted authority is persisted without
an IPC ticket. It cannot be selected by an applier record; that record still
accepts only Activate, Renew and Release. Terminal, TOTP, nonce, policy and
saved-member absence checks all remain required.

Enrollment stages unpublished secrets inside root-owned 0700
`/etc/spudguard/.enrollment`. The shared service UID cannot traverse it, including
after an interrupted write. Active secret publication remains root:sg-exec 0640.

## Typed approval menu (step 2)

The quarantine-config.v1 schema stays unchanged. `approver` omitted or `"totp"`
selects Code per node (B); `"sk"` selects Two hardware keys (A); `"sk-one"` selects
One hardware key (A-); `"two-codes"` selects Two codes with approver (B-);
`"ssh-key"` selects SSH key on a computer (B).
These use the existing verification/custody paths. The selected verifier
propagates failure without fallback. Grades and availability come from the public
`spud_response::approval_methods::METHODS` table. Unavailable entries are not
install options. Existing binaries do not gain new approval algorithms.

`spudctl approval-methods` is read-only. It reports the configured method only
when trusted local configuration is readable; otherwise active is null. Neither
this output nor the console menu proves readiness or grants authority.

No runtime method-change path exists. Initial install is not a method-change
API. The pure `check_method_change` policy refuses an unapproved change, requires
current-method approval even for upgrades, and keeps the full 24h pending delay
for downgrades. A future implementation must supply exact-change-bound verified
approval and durable confirmation timestamps, not caller assertions. Root editing
the configuration is outside this API and remains within the existing root
trust boundary; this build does not claim to prevent root tampering.

RecoveryOnly is an authority scope. Manifest admission rejects all kinds except
Release for that scope, before calling a verifier. Replacement of a lost method
is a separate root-terminal operation, never an Activate/Renew manifest.
PrintedList cannot be configured as an action method or used by the generic
signature verifier. Its release path validates an exact local expiring lease
and uses saved-plan cleanup; replacement uses durable same-method pending
custody. Existing console cleanup and key-class restrictions remain intact.

## Document wait

`quarantine.json` may set `document_wait_seconds`, 0 to 604800. Absent means 0:
documents are active at confirmation. A clock that went backwards still refuses.
Printed-code replacement and `--enroll-totp --reset` always wait 24 hours. A
replacement proved by a valid current code is immediate.

## Circuit breaker (optional, off unless set)

`src/circuit_breaker.rs` behind `src/breaker_gate.rs`. Where it is on, every new
containment first reserves a place under fixed ceilings (one lease an hour, four
blocks an hour, six of either a day) and is refused, with nothing run, when the
breaker is tripped, full, damaged, missing or cannot be written. Two failures in
a row, or one removal that cannot be confirmed, trip it until a person resets it.
A release, unblock, rollback or expiry never asks: it is done first, then noted.
The ceilings count leases and renewals the owner approved too.

- Leases: optional key `circuit_breaker` (`true` or `false`) in
  `quarantine.json`. Any other value refuses containment
  (`breaker_config_invalid`) and never a release. An older build refuses the key.
  State in `<state_root>/breaker`. Root at a terminal:
  `sg-apply --console-breaker init`, `status` or `reset`.
- Address blocks: optional `/etc/spudguard/block-breaker`, root-owned, `on` or
  `off`. Absent is off; anything else refuses blocks. State in
  `/var/lib/spud-block/breaker`. Root at a terminal:
  `spud-block-apply --breaker init`, `status` or `reset`.

Run `init` once before switching it on: switched on without its state, it refuses
every containment. Nothing else creates or replaces that state.

`ReadOnlyPaths=-<state_root>/breaker` is required of every unit that runs
sg-verify (`sg-verify@`, `spudguard-passkey-submit@`), and the path must not be
writable to `spudguard-notify.service`, whose only writable path is
`notifications/`. Once `breaker/` exists, sg-verify and sg-notify refuse
(`applier_custody_not_separated`, `verifier_custody_not_separated`) where they
can write it, so install these units **before** `init`. The `-` lets the unit
start where the breaker is off. Do not mount it read-only in `spudguard-execd-net@` or
`spudguard-guardian`: sg-apply charges it and sg-guardian notes what ended there.

sg-verify asks the breaker first and cannot write it. A charge made while the
clock was not trusted counts until it is dated, and the guardian's cycle does
that, within a second of the clock being trusted again.

A containment that was charged and whose end was never written (the program was
killed, or the disk refused it) refuses every further containment
(`breaker_unsettled_action`), also after a restart, until root has looked at what
is in force and run `reset`. Releases and expiry go on, and do not clear it.

## One hardware key

Choose `approver: "sk-one"` at initial setup. Existing `"sk"` still means two
hardware keys. Omitted and `"totp"` still mean code per node. Older binaries
refuse the new value. A failed check never tries a different method.

Keep a recovery route. The printed list provides explicit root-terminal recovery. The node Shell can
still release machines and leases expire on their own. Same-method lost-key replacement
uses the printed recovery commands described below.

One key approves actions. Rule changes rely on Shell access instead of a second key. The optional document wait adds a second chance. PIN verification and a touch are required. Counterless
keys refuse in this mode. Actions use `manifest@spudguard`. Document confirmation
uses `documents-one-key@spudguard`, over the canonical registry/policy body pair.
An action signature cannot confirm documents. A document signature cannot act.

Reuse the root-trusted allowed_signers, revoked_keys and signers.json files.
Pin exactly one key, with class `act`. Do not add an admin pin or a second key.
The allowed_signers rows must all name that same key and allow both namespaces.
Keep existing ownership, mode, revocation and verifier-binary pin checks.
The gateway MAC still comes from signers.json, as in two-key mode.

Run `sg-verify --lease document-signing` to print the exact pair digest and
signing command. It only reads and validates documents. It prints no secrets.
On the computer holding your key, substitute its local key path for KEY_FILE
in the printed command. SpudGuard never handles the private key.

At the node root Shell, run `sg-verify --lease confirm-documents`. Paste the
single base64 line from that signing command and press Enter. No EOF or Ctrl-D
is needed. Both input and output must be terminals. Pipes, redirected output,
non-interactive jobs and courier paths refuse. Invalid documents and denylisted
targets refuse before any signature is read or consumed.

Confirmation queues a node notification before saving its time. Queueing does
not prove phone delivery. Configure and qualify the independent notification
consumer. Documents are active at confirmation unless `document_wait_seconds` is set.
Restart does not shorten it. No runtime bypass is provided.

For same-method lost-key replacement, use the printed recovery workflow below.
It requires an explicit root terminal, durable notification and the full 24-hour
pending interval. The old key is cancel-only while pending. If both the current
key and printed list are unavailable, stop and mask actors, retain evidence and
qualification, establish that no lease remains, and seek separately reviewed
offline recovery and requalification. A direct trusted-file edit is not an
approved rule change or protected rotation. Never delete journals to clear
counters, confirmations or the wait.

One-key unfreeze requires the root Shell and an exact fresh Unfreeze manifest
with the usual signed approval envelope, entered as one JSON line. It retains
time, readiness, nonce and saved-member checks. It never unmasks services.
Two-key unfreeze requires both K-act and K-admin over the same exact fresh
manifest in `manifest@spudguard`. Both require PIN verification and touch.
Use one `{manifest,approval,admin_approval}` JSON line at the root Shell.
`approval` is the usual K-act Approval. `admin_approval` is a SignatureEnvelope.
The pinned keys must be independent. A document signature cannot substitute.
This keeps return to service at least as strong as one-key approval.
After verified cleanup, Unfreeze ends the matching live usage reservations
before clearing freeze. Usage history, incident limits and rate limits remain.
Changing from two keys to one is a downgrade and needs the full 24-hour wait.
There is no runtime method-change command.

## Passkey verification core (unavailable)

Phone passkeys are the planned main free method. Both menu rows stay unavailable.
Production config refuses `passkey-device` and `passkey-synced`. There is no switch
or environment override. Existing `totp`, `sk` and `sk-one` keep their meanings.

The node core verifies ES256 assertions. Every envelope binary field is unpadded
base64url. `signature` contains an ASN.1 DER ECDSA signature. `key_id` names a
local pin alias. A pin binds that alias to one credential ID and public key.
Action challenges are the raw 32 bytes of the exact manifest SHA256 digest.
The client encodes those bytes as unpadded base64url in clientDataJSON.
Document challenges are SHA256 of `SPUDGUARD-PASSKEY-DOCUMENTS-V1\0` followed by
the raw digest of the canonical registry/policy body array. The null is one byte.
An assertion cannot move between those domains.

The preview trusted pin file has exactly `mode`, `rp_id`, `origin`, `credentials`.
Mode is `device` or `synced`. The origin is an exact HTTPS DNS origin without a
port or path. RP ID is that host or its DNS suffix. Set a stable network-wide RP
ID and origin. Credentials has one entry, or two with an optional backup.
Each entry has exactly `id`, `credential_id`, `public_key`. ID is a local token
of at most 64 characters. Credential ID is at most 1023 bytes. Public key is a
65-byte uncompressed P-256 SEC1 point. Both binary fields use unpadded base64url.
Duplicate aliases, credential IDs and public keys refuse. Load through the
existing root-owned, single-link, no-follow, bounded trusted-file reader.
No file is automatically installed. No attestation is required for this free
profile. Device-only classification trusts signed BE flags, not device pedigree.

The read-only command is:
`sg-verify --validate-passkey-registration RP_ID HTTPS_ORIGIN CHALLENGE device`
Use `synced` for the separate synced choice. CHALLENGE is the independently
obtained random registration challenge, at least 32 bytes, unpadded base64url.
Stdin is one bounded JSON blob with `credential_id`, `client_data_json`, and
`attestation_object`, all unpadded base64url. Only `fmt=none`, an empty attStmt,
and an EC2/ES256/P-256 COSE key are accepted. The command prints proposed public
pins. It never installs them or approves enrollment or replacement.

The later one-line document paste form is the exact SignatureEnvelope JSON:
`{"alg":"webauthn-es256","key_id":"primary","signature":"BASE64URL_DER","authenticator_data":"BASE64URL","client_data_json":"BASE64URL"}`
No interactive passkey confirmation command exists yet. The core helper requires
Shell presence, validates both documents and the denylist before verification,
queues the audit notification, and saves confirmation time after queueing.
The admission helper requires the full 86400 seconds, including first setup.
Guarded dispatch calls it on both verifier and applier paths. Production
selection still refuses before this route can run.

Counter custody needs the shared writer lock. Zero counters are allowed until a
nonzero counter is seen. New assertions must then advance. Exact prior envelopes
can be rechecked by the applier. Single-use manifest nonces and immutable tickets
remain required; counterless assertions alone are not replay protection.
Counter files are bounded and immutable. Exhausted custody refuses. No clearing
or bypass command exists. Do not delete custody to reset counters or the wait.

Before selection can be enabled, review and qualify the separate page and HTTPS
setup below, establish a trusted registration/import ceremony, qualify the guarded
selected-method dispatch, nonce/ticket and
notification behavior through that route, and test real phones and browsers.
Review recovery and protected credential replacement separately. The console
stays read-only. These helpers do not grant deployment qualification.

## Separate passkey frontend preview (disabled)

`sg-approval` is a distinct binary built from the console package. It never adds
routes to spud-console. Its unprivileged identity is `sg-approval`, separate from
sg-exec and courier. Never grant it verifier-private write access or membership
in sg-exec. It serves only 127.0.0.1:8788 behind a local HTTPS reverse proxy.
The proxy owns TLS access; the frontend holds no TLS key or approval secret.
Configure root-owned approval.toml with one exact port-443 HTTPS origin. See
`../spud-console/src/bin/approval/README.md` for boundaries and protocol.

`sg-verify --passkey-request` reads the existing bounded ActionManifest on stdin,
shape-checks it and computes its digest/challenge on the executor side. It reads
root-trusted passkeys.json and emits only manifest and public ceremony options.
It does not admit or change state. Root must publish that output atomically as
/run/spudguard-approval/pending.json, root-owned, not writable by frontend/courier.
Only one pending display exists. The verifier always re-parses and recomputes
on `--lease admit`; stale or swapped signatures cannot authorize another digest.

New spudguard-approval.service and spudguard-passkey-submit.socket/@.service are
preview assets only. They have no enable/install hook and must not be started
by installation. The separate root:sg-approval 0660 socket reuses `--lease admit`,
not custody_ipc's unrelated claim protocol. Existing totp/sk/sk-one meanings and
availability guards are unchanged. No new acceptance path bypasses those guards.
The passkey admission branch queues an executor-owned audit notification with
the full exact manifest before ticket issuance. Queue failure withholds the ticket.
No actual phone delivery has been qualified. The phone prompt names the site,
not the action; the independent notification is the second display check.

Registration is a public, one-line export only. Generate the challenge in the
root Shell, enter it on the page and validate against that original challenge
with --validate-passkey-registration. Pinning remains manual root administration.
The frontend never receives a ticket: `sg-verify --lease relay` passes it to the applier and returns one result line. The local software frontend-to-core admission proof runs under distinct UIDs
via tests/netns/passkey-frontend.sh. Live service/effects and phone qualification
remain open; neither method is selectable.

## Two codes with approver

Choose `approver: "two-codes"` during initial setup. The grade is B-.
Approve signs quarantine, renew and release. Admin signs the exact registry and
policy body pair. Nodes keep only public keys. Existing methods keep their
meanings. Verification never falls back to another method.

Use an isolated approver machine. A small dedicated VM is suggested. Keep AI
workloads and general-purpose software off it. A takeover can approve on every node.
Both authenticator secrets and both signing keys live there. If it is down,
new approvals stop. Leases still expire. Node Shell cleanup still works.

The approver is terminal-only. It has no network listener or socket. A root
operator starts `sg-approver` in a real terminal. Signing drops to the dedicated
`sg-approver` account before it opens private material or consumes a code.
The optional sandboxed service uses the local console. It is disabled by default.
Installation never enables or starts it. It has no capabilities. No HTTPS setup
is needed by the signer. Use your existing protected browser Shell for access.

On the approver, install the binary at
`/usr/local/libexec/spudguard/sg-approver`. Provision the separate account using
`spudguard-approver.sysusers.conf`. Keep its group empty and unique. Never share
its UID or group with sg-exec, a courier or a frontend. Install only the public
site files needed for validation under `/etc/spudguard`: quarantine.json,
qualification.json and protected.json. Keep their existing hash bindings and
root custody. Do not copy node secrets, authority or private state.

Run `sg-approver --enroll` from the root Shell. Add the Approve entry to your
phone app. Enter its code. Then add Admin and enter its code. Secrets appear
once on the terminal. Finish both confirmations within one hour. Turn off Shell session recording. Do not copy the terminal
transcript into notes or tickets. A failed confirmation activates nothing.
Interrupted publication refuses further enrollment for owner review. It never
silently replaces keys or clears journals. There is no reset or rotation command.

Private material is root:sg-approver 0640 under `/etc/sg-approver`, whose mode
is 0750. Only the dedicated account can read it besides root. Its separate
Approve and Admin journals are 0700 under `/var/lib/sg-approver`. Preserve them.
Enrollment consumes the activation codes. Wait for a new code before signing.
Five wrong attempts in ten minutes lock that role, including after restart.
The other role has separate replay and lockout records. Codes are never saved.

Enrollment prints a public JSON line. `sg-approver --export-public` prints it
again from a terminal. Pin only that line as root-owned
`/etc/spudguard/approver-public.json` on each node. It has exactly `approve`
and `admin`, each a lowercase 64-digit hex Ed25519 public key. Use a single-link
file with no group or other write access and trusted parent directories.
Private keys and TOTP secrets must never go to nodes.

For a phone-only operator, open your existing browser Shell on the approver.
Place the exact node manifest in a root-owned request file. Run
`sg-approver --sign approve /PATH/request.json`. Read the target, action,
duration, digest and expiry. Enter the Approve code at the hidden prompt.
Copy the single JSON envelope line back to the node's approval carrier.
The carrier contains the original manifest and the approval's manifest_digest,
received_at and envelope, as used by `sg-verify --lease admit`.
A changed manifest, wrong code, reused code or expired request refuses.
The signer is a display and signing tool. Node admission remains authoritative.

For rules, run `sg-verify --lease document-signing` at the node. Transfer its
exact JSON request to a root-owned file on the approver. Run
`sg-approver --sign admin /PATH/request.json` from the approver root Shell.
Review the targets, document serials and digest. Enter Admin at the hidden
prompt. At the node root browser Shell, run
`sg-verify --lease confirm-documents`. Paste the envelope as one line and press
Enter. Both input and output must be terminals. Documents and every target's
denylist check run before signature input or verification. Confirmation queues
a node notification before saving the time. Queueing does not prove delivery.
If `document_wait_seconds` is set, it applies even at first setup and survives restart. Serial
rollback checks remain in force. There is no wait bypass.

Action and document signatures use separate keys and domains. Neither can be
used for the other. Admin also signs return to service. Put the exact fresh
Unfreeze manifest in a root-owned request file. Run
`sg-approver --sign admin /PATH/request.json`. Review the return-to-service
summary and enter Admin. Approve cannot sign Unfreeze. At the node root Shell,
run `sg-verify --lease unfreeze`. Paste one `{manifest,approval}` JSON line.
Use the original manifest and the Admin envelope in the usual Approval wrapper.
Unfreeze uses `two-codes-unfreeze-v1@spudguard`. Actions and documents cannot
substitute. Admission, saved-member absence and external-freeze review remain
required. Root Shell cleanup remains available. Unmasking services needs separate
owner review. Do not edit state or delete the freeze marker to resume service.
The gateway MAC comes from the root-trusted quarantine config, as with TOTP.
Moving from a higher grade to this method is a downgrade and needs the full
24-hour policy wait. There is still no runtime method-change command. Two-codes credential
replacement is outside the printed recovery workflow. Do not edit trusted files to bypass those protections.


## SSH key on a computer

`ssh-key` is available for initial setup. The grade is B. The key sits on a
general-purpose computer and should be passphrase protected. SpudGuard cannot
enforce a passphrase. No touch, PIN, UP, UV or hardware counter is claimed.

It can start, renew and release expiring leases and return a node to service.
It cannot place or release a hold, escalate, or approve a remediation: a hold
never expires, and this key has no touch or PIN. Use a stronger method for those.

The initial-setup profile uses `approver: "ssh-key"`. Pin exactly one
plain `ssh-ed25519` key in the existing root-trusted signers.json, with class
`ssh_key`. Keep the existing id, principal, key_digest (SHA-256 of the full SSH
public blob), gateway_mac and ssh_keygen_sha256 fields. Every allowed_signers
row must name that same key and authorize its pinned principal. Permit only
`manifest@spudguard,documents-ssh-key@spudguard` in the namespace option. Keep
revoked_keys and the existing ownership, mode and single-link custody rules.
SK keys, other algorithms and other roles refuse. Both strict in-process
verification and the independently pinned ssh-keygen verifier must agree.
Failure never selects another approval method.

`sg-verify --lease document-signing` is read-only. It validates both document
bodies and denylisted targets, then prints their exact digest and a signing
command. Run that command on the computer holding the key, replacing KEY_FILE
with the local throwaway or operator-approved key path. SpudGuard never reads
the private key. At the node root terminal, run
`sg-verify --lease confirm-documents` and paste the base64 line. Both input and
output must be terminals. Documents are validated before signature input.
The exact document binding is durably consumed before notification and time
publication; replay cannot restart or shorten the wait. A failure after
consumption fails closed and may require separately reviewed owner recovery.
No reset command or journal deletion procedure is supplied.

Confirmation queues a notification; queueing does not prove delivery. Qualify
the independent notification consumer. If `document_wait_seconds` is set, it applies even at first setup and survives restart. Document signatures cannot approve actions;
action signatures cannot confirm documents. Preserve the confirmation records,
manifest nonce journal, authority records and document serial history.

For actions, sign the exact manifest digest bytes with
`printf %s 'DIGEST' | ssh-keygen -Y sign -f KEY_FILE -n manifest@spudguard`.
Use the armoured output in a SignatureEnvelope with `alg: "sshsig-ed25519"`
and the pinned key_id. Put it in the usual Approval carrying manifest_digest
and received_at beside the original manifest. Admission validates the manifest;
a signature alone grants no action. Durable manifest nonces prevent replay
because this key has no hardware counter.

Return to service uses a fresh exact Unfreeze manifest in the same action
domain. At the root terminal, run `sg-verify --lease unfreeze` and paste one
`{manifest,approval}` JSON line. Normal admission, readiness, nonce, saved-member
absence and external-freeze checks remain. Successful Unfreeze returns the
method to service without unmasking actors or erasing evidence. Root Shell
cleanup and natural lease expiry remain available. There is no runtime method-change
command. Same-method lost-key replacement uses printed recovery below. Do not edit trusted files
to bypass approval or delete journals to clear replay protection or the wait.


## Printed recovery list

At a root terminal on the node, use `sg-verify --lease recovery-generate`.
Authenticate with the configured current method. There is no fallback after a
failed method. Print the ten codes shown once and keep them offline. Each code
has 160 random bits; only salted HMAC tags are journalled. To revoke the old
list and print a new one, use `sg-verify --lease recovery-regenerate` and again
authenticate with the current method. Preserve all private state and journals;
regeneration does not clear wrong attempts or lockout.

`sg-verify --lease recovery-release` asks for one exact current, local,
unexpired lease UUID before asking for a code. It runs the existing saved-plan
cleanup path. Holds refuse. Codes cannot start, renew or escalate quarantine,
sign holds, unfreeze the node, or confirm registry or policy documents. Printed
recovery is an explicit operator ceremony and cannot be configured as an action
method. Its separate RecoveryOnly scope does not lower quarantine's action grade.

`sg-verify --lease recovery-replace` replaces lost credentials for **totp,
ssh-key, sk, sk-one and two-codes**. Passkeys are outside this recovery workflow
and return `recovery_method_unsupported`. The replacement must name the
same method. A cross-method change must follow the normal current-method policy;
recovery does not grant current-method approval for that change.

For two codes, enroll a new approver, then paste the public pins from
`sg-approver --export-public`. To authenticate generation, regeneration and
cancellation, save the printed line to a root-owned file on the approver and run
`sg-approver --sign admin FILE`. Check that its digest matches the node, then
paste the one-line envelope back.

For TOTP, scan the displayed new account and confirm its code. For key methods,
paste one public JSON bundle with `signers`, `allowed_signers` and `revoked_keys`.
`signers` has the same schema as signers.json; retain gateway_mac and
ssh_keygen_sha256. Use only public keys, with the roles and namespaces required
by the current method. No private key is accepted. For authenticated generation,
regeneration and cancellation, sign the displayed command digest in the stated
namespace and paste its SignatureEnvelope JSON; sk requires an array containing
independent action and admin envelopes. Each command digest has a fresh nonce.

The notification is durably queued in the node outbox before pending state is
published. Delivery is separate. Pending state survives restart for the full
24 hours. While pending, the old credential is cancel-only and the new credential
approves nothing. Leases still expire in the kernel. Inspect with
`sg-verify --lease recovery-status`. Cancel using
`sg-verify --lease recovery-cancel` authenticated by the old credential; activate
after the wait using `sg-verify --lease recovery-activate`. Activation atomically
publishes the credential and retains journals, nonces, confirmations and failures.
An interrupted activation remains fenced; repeat activation to reconcile the
verified installed credential. Never delete state to clear lockout or the wait.

`sg-verify --enroll-totp --reset` remains available without a printed list, but
now queues the same pending replacement instead of instantly activating a new
secret. Ordinary repeated TOTP enrollment also uses pending replacement.
For interrupted initial enrollment, run `sg-verify --repair-totp-enrollment` at
the root terminal. A proven published hard-link alias is removed while keeping
the active credential; proven unpublished material is retained privately and
enrollment can restart. Uncertain inode/custody evidence fails closed with
`enrollment_repair_uncertain_owner_review_required` or
`enrollment_repair_may_have_activated_owner_review_required`: preserve evidence and seek
owner review rather than editing credential files or journals.

A missing active TOTP secret with prior use/failure custody refuses new initial
enrollment with `enrollment_missing_active_secret_owner_review_required`. Preserve
the state and seek owner review; missing material is not permission to bypass
the replacement wait. Printed release and existing root emergency cleanup remain
independent of pending credential replacement.

Activation history also fences a missing activated key bundle. The original
pins cannot silently become active again: preserve evidence and seek owner
review on `recovery_active_credential_missing_owner_review_required`.

## Boot table

`spudguard-table.service` runs `sg-table-load` at boot. It is the only SpudGuard unit enabled at boot on an installed node. The script checks the source file against `static_source_sha256`, loads the table only if it is absent, and checks the live table against `static_dump_sha256`. If that check fails, it removes the table it just loaded. It never replaces or flushes a table that is already there. The chains accept by default and the maps start empty, so a failure leaves traffic alone and only means containment is not ready. Nothing depends on the unit, so it cannot hold up boot.

## Stage A4 offline actions

The `stage_a4` library accepts two v2 profiles. File access requires the
optional `store` feature. The default build provides request and record checks.
No command, service, standing grant or automatic rollback is enabled. A passing
fixture does not qualify an installation.

| Action | Signed profile | Additional evidence |
| --- | --- | --- |
| `collect_evidence` | `Preserve` on a verified Q1 or Q2 lease, one bridge node | `preserve` contains only the action and `probe_id`. The plan digest covers the case, target, lease, probe, sorted files and both directory identities. |
| `exact_undo_fix` | Owner-initiated `RevertS1` on a verified Q2 hold, one bridge node | The signed plan and remediation steps bind the exact undo request. The evidence digest pins the recorded successful fix. The target must allow file remediation. |

Both profiles require the installed qualification v2 and its matching receipt,
the reviewed Stage A3 drill digest, accepted registry and policy, private state
custody, an unfrozen executor, guardian health and live target identity.
Only the existing hardware approval methods can admit these actions. K-act
requires UP and UV. Signature charges and nonce consumption are durable.
The executor checks the plan against the original containment, including its
instance, verified layers and deadline. A hold still has a bounded action
window. A new request cannot extend an existing lease.

An integrator must supply a trusted `LocalState` under the executor writer
lock. It reads local custody, verifies the site-approved plan and drill,
and refuses uncertain or shared snapshots. No such provider is installed.
Do not populate these observations from a submitted manifest, a desk report
or an agent's assertion. The ordinary bridge path still rejects both profiles.

### Evidence collection

1. Inspect an exclusive, stopped snapshot and a separate private destination
   with `evidence::dry_run`. Both roots must already be executor-owned and
   mode 0700. The inspection checks names, descriptors and byte budgets
   without reading contents, charging an approval or writing files.
2. Call `stage_a4::collect_evidence` with the reviewed request and hardware
   approval. The executor re-evaluates scenario permission and dependency
   readiness against the registry target. The local provider must reserve
   the current per-target and site budgets and return a matching live
   decision. Missing inputs refuse. The shortest remaining deadline applies
   on both the wall clock and the boot clock.
3. Retain the receipt digest independently through `LocalState::evidence_anchor`.
   The single mode-0600 record contains a timestamped bundle, the canonical
   SHA-256 of each entry, the bundle digest and the receipt. Publication on
   GNU Linux uses a synced staging file and a no-replace rename.
4. Use `evidence::read_receipt` or `evidence::verify` with the retained hash.
   A recognized duplicate can only read the matching result. A missing
   record, missing anchor or interrupted publication needs inspection.
   Never recreate an anchor from the file or refund uncertain reservations.

The fixed probes accept only selected staged process and socket counters,
service and timer definitions, cron and profile entries, local binaries and
the preload list. Process and socket inputs are regular snapshot files.
The bundle retains counts, metadata and hashes without exporting contents.
The limits are 32 files, 128 KiB per file, 2 MiB total input and 2 MiB for
the complete encoded record. No member is truncated or silently omitted.

The [offline execution contract](../spud-remediate/EXECUTION.md) describes
the separate exact restore, its evidence requirements and interrupted operations.
