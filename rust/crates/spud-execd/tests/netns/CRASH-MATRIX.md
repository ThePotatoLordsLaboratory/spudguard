# Bridge Q2 crash matrix

Build debug and release with `--locked` and `CARGO_TARGET_DIR=rust/target/quarantine-ready` (the
path these drivers look in). Then run, from the repository root:

```sh
python3 rust/crates/spud-execd/tests/netns/crash-matrix.py /absolute/private/result.json
```

Optional operation arguments after the result path restrict a regression run.
The driver discovers the actual executed points in a successful operation, then
SIGKILLs a fresh process at every ordinal in a fresh user/network namespace.
Eight independent namespaces run concurrently; no state or nft tables are shared.
The outer harness checks host tables before and after every namespace. Host
listing is serialized; it never mutates a host table. A worker failure remains a
failing cell and the final process exits nonzero.

Each exclusive write has points after create, write, file fsync and directory
fsync. Empty files model interrupted writes and must never become authority.
Additional points cover claim revalidation, ticket response, nft commit before
readback and successful readback before a journal write. Claim records are tested
inside activate, renew and release, where the real handoff runs. Cold admission
also covers writer-lock creation and initial document serial acceptance. TOTP
success and failure use the real custody implementation with a debug-only local
secret/code fixture; lifecycle manifests use the existing software signer fixture.
Neither constitutes a live authenticator or production identity qualification.

Every killed cell checks prior and post-crash evidence hashes, fresh-process
reconcile with no new submission or extended kernel expiry, bounded exact-input
replay, and connectivity for both guest and neighbour after the original kernel
expiry with no surviving actor. nft JSON expires values are seconds. Recovery is
repeated to check idempotence. Partial files may legitimately fence both admission
and guardian: a named refusal with retained evidence and kernel expiry is a safe
result, not a healed transaction. A completed kernel expiry can precede authority
expiry; guardian may temporarily report guardian_readback_failed in that gap.
No refusal is represented as an active recovered lease.

The release test checks all three role executables for absent injection env,
trace and nft boundary identifiers and invokes each with hostile injection env;
they must refuse the debug namespace profile without a trace or signal exit.
All injection implementation and call sites are cfg(debug_assertions); release
builds contain no injection code. This is process-crash testing, not simulation
of a power loss, disk cache loss or every possible byte-level storage failure.

## Unexplained failures

One run failed three adjacent `renew` cells: each ended in a clean refusal at a
file's `:created` point, before `:written`, instead of the planned kill. The
same refusal family appears on a deliberately tiny tmpfs, which fits a full
temporary filesystem, but free space during that run was not recorded. Later
runs passed 160 of 160 with at least 3.9 GB free. Failed cells now report free
bytes. A repeat with plenty of free space would be a real defect.
