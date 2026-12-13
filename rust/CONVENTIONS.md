# SpudGuard Rust workspace: conventions

The rules every crate in this workspace follows.

## 0. Change with care

`crates/spud-proto` and `crates/spud-store` are the foundation: every other crate builds on their
types, digests and storage rules, so change them only deliberately and with their tests. The
lint and release settings in `Cargo.toml`, the pinned dependencies in `Cargo.lock` and
`rustfmt.toml` are shared too. Always build with `--locked`.

## 1. Build rules

- Rust 1.99, edition 2024, resolver 3. Run cargo from this directory:

  ```sh
  cargo build  -p <crate> --locked
  cargo test   -p <crate> --locked
  cargo clippy -p <crate> --all-targets --locked -- -D warnings
  ```

- Tests need no network and contact no host.
- Upstream (Wazuh, Zeek, …) code must never be copied. Work only from this project's own code
  and docs, and from its independently written specifications.
- Process isolation, where a test needs it, uses the re-exec pattern in
  `crates/spud-store/tests/lock_preservation.rs`.
- Do not reformat code you are not changing. `rustfmt.toml` sets `max_width = 120`.

## 2. Crates

| Crate | Binaries | What it holds |
|---|---|---|
| `spud-proto` | | Canonical JSON, strict parser, digests, frames, domain types. No I/O, no internal dependencies. |
| `spud-store` | | The only opener of SQLite and state files. Re-exports `rusqlite`. |
| `spud-sys` | | The one crate with `unsafe` code: packet capture and socket peer credentials |
| `spud-core` | | Queue, ledger, cases and evidence, retention, archive, outbox, registry, health, metrics |
| `spud-cases` | | Case model and state machine; read-only, lock-safe case and archive queries |
| `spud-ingest` | | Collector, normalisation, routine bindings, source quarantine, feed record checkers |
| `spud-detect` | | Detection rules and correlation; offline replay |
| `spud-intel` | | Threat-intelligence lists and lookups |
| `spud-ai` | `sg-verdict-eval` | Evidence for review, prompt builder, verdict validation, the harness door, evaluation |
| `spud-notify` | | ntfy publication, batches, brief, acknowledgement poller |
| `spud-backup` | | Backup verbs over the SQLite online backup API |
| `spud-console` | `spud-console`, `sg-approval` | axum and maud, loopback, no client JavaScript |
| `spud-response` | | Response policy and admission. The default build is executor-safe; feature `desk` adds SQLite, tokio, serde_json |
| `spud-remediate` | | Facts, fixed action catalogue, policy engine (run again inside the executor) |
| `spud-execd` | `sg-verify`, `sg-apply`, `sg-guardian`, `sg-approver`, `sg-notify`, `spud-block-apply`, `spud-block-sign` | Node executors. Synchronous: no tokio, HTTP, SQLite or serde_json |
| `spud-labgate` | `lab-gate`, `lab-ssh` | Owner-approved SSH custody, scoped to a host and an operation |
| `spud-wire` | | Sensor wire: frames, message types, pinned TLS 1.3 |
| `spud-agent` | `spud-agent`, `spud-rootwatch` | Endpoint sensor and its root reader; SQLite spool |
| `spud-netsensor` | `spud-netsensord` | Network sensor |
| `spud-flow` | `spud-flowd`, `spud-flow-case`, `spud-dns-hours`, `spud-network-summary`, `spud-traffic-report` | Flow collection and summaries |
| `spud-feeds` | `spud-feedsd`, `spud-dns-fetch`, `spud-dns-counters` | Receivers and collectors for gateway, storage and DNS feeds |
| `spudctl` | `spudctl` | Operator command line |
| `spudd` | `spudd` | The manager and the sensor gateway; wires the other crates together |

**Crates talk through traits at their boundaries.** Keep dependencies between library crates to
those in the manifests. If you need something from another crate, define a small trait in **your**
crate (for example `trait LedgerSink { fn append(&mut self, kind: &str, body: &Value) -> Result<…> }`),
code against it, and supply a test double; `spudd` wires the real implementation.
Data that crosses a crate boundary uses `spud-proto` types, or a `spud_proto::Value`
payload with a `schema` string.

**Executor rule.** Code reachable from `sg-verify`,
`sg-apply` or `sg-guardian` (that is, `spud-execd`, `spud-response` without `desk`, and
`spud-remediate` without `store`) must not use SQLite, tokio, HTTP or serde_json.
`sg-apply` must not link serde_json; parse readback with `spud_proto::strict`. Executor
state lives in `O_EXCL`/fsync/rename files (`spud_store::fs`, behind `spud-execd/store`).
Executors use as few dependencies as possible; check with `cargo tree -p spud-execd -e normal`. `spud-response` must
compile **both** with and without `--features desk`; test both.

## 3. Errors, panics and untrusted input

- One `thiserror` error enum per crate, with `fn code(&self) -> &'static str` returning
  stable snake_case codes. Use `spud_proto::Rejected::new("code")` for validation failures.
- `anyhow` only in a binary's `main`.
- No `unwrap`, `expect`, `panic!`, indexing or slicing on any path that sees untrusted
  input. Put this in every lib.rs that parses, decides or enforces (proto and store do):

  ```rust
  #![forbid(unsafe_code)]
  #![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
  #![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]
  ```

- `#![forbid(unsafe_code)]` in every crate except `spud-sys`. The workspace also forbids `unsafe_code` and
  warns on `clippy::all`. Fix clippy warnings in your crate.
- Bound every input before allocating: bytes, lines, records, depth, string length,
  element counts, time. Reuse the existing constants (for example `MAX_EVENT_BYTES` = 65536).
- Never log untrusted text, request bodies, secrets or file contents. Log codes, digests
  and counts. `spud_proto::de::DeError::message()` can quote input: log `.code()` only.
- No shell, ever. Use `std::process::Command` with an absolute program path, fixed argv,
  `env_clear()`, and bounded stdout/stderr capture. Data never becomes shell text.
- No custom cryptography. Use `ed25519-dalek` (`verify_strict`), `p256` (ES256), `ssh-key`
  (SSHSIG framing; parse the FIDO UP/UV flags yourself), `sha2`, `hmac`, `subtle`
  (constant-time comparisons), `zeroize` (secrets), and rustls with **ring**.

## 4. JSON, digests and shared types (`spud-proto`)

- **Anything hashed, signed or stored** is serialized with
  `spud_proto::canonical::to_vec_serialize` or `spud_proto::canonical(&x)`. That is
  Python `canonical()`, byte-for-byte. **Never hash `serde_json` output**: it differs from
  Python (for example `1e16` versus `1e+16`, unescaped non-ASCII, and int/float handling).
- **Untrusted JSON** is parsed with `spud_proto::strict::parse(bytes, &Limits)` or
  `spud_proto::from_slice::<T>(bytes, &Limits)`. These reject duplicate keys (code
  `duplicate_json_key`) and NaN/Infinity (`nonfinite_json`), and enforce explicit limits:
  `Limits::EVENT` (64 KiB), `IMPORT` (4 MiB), `FIXTURE`, `LEDGER_BODY`, and `MANIFEST`
  (64 KiB, integers only). Add `#[serde(deny_unknown_fields)]` to mirror Python `exact_keys`.
- `spud_proto::Value` keeps the int/float distinction (`1` ≠ `1.0`), big integers, and
  `-0.0`. Use it for opaque or legacy bodies. `serde_json` is allowed for ergonomics (HTTP
  bodies, tests) in non-executor crates; interop is `Value::try_from(serde_json::Value)`
  and back (feature `serde-json`, already enabled where serde_json is a dependency).
- Digest helpers mirror the Python sites exactly: `digest_value`/`digest` (`digest(x)`),
  `event_id_for` (`"evt-" + digest(item)`), `ledger_entry_hash` and
  `ledger_entry_hash_stored` (ledger chain; prefer the stored-bytes form when verifying
  history), `operator_audit_hash`, `digest_excluding` (`record_digest`), `ContentChain`
  (archive segment content digest), and `sha256_hex` (raw bytes).
- `Timestamp` preserves int versus float form, because it changes digests. Values read from
  a SQLite REAL column are floats in Python: use `Timestamp::from_secs_f64`.
- **v1 versus v2.** Stored records stay v1. Wire and IPC use
  `canonical::v2` (i64 only, mandatory `schema`, depth ≤ 16, 256 KiB) inside `frame`
  (4-byte big-endian length, 256 KiB cap, checked before buffering).
- Shared types: `EventId` (`evt-<sha256>`, Python parity, **not** a UUID), `CaseId` (event
  form or UUID), the UUID IDs (`LeaseId`, `ManifestId`, `ReceiptId`, `VerdictId`,
  `EvidenceId`, `PlanId`, `ProposalId` `rp-…`, `EvidencePackId` `ep-…`), `Severity`
  (Wazuh level mapping), `Alert` (the exact Python `intake.normalize` item; unknown fields
  are preserved), `Evidence`, `CaseSummary`/`CaseState` (with legacy queue-state mapping),
  `Verdict`, `QuarantineLevel`/`LeaseMode`/`Layer`/`Lease`(=`Hold`), `ActionManifest`
  (`spudguard.manifest.v1`, `parse_admission` = Q&R §5.5 step 1 plus shape),
  `SignatureEnvelope`, `Receipt` (hash chain), `RemediationProposalEnvelope` (versioned,
  opaque payload, self-digest), and `Asset`/`Target`/`Protection` (a missing protection
  field means **protected**).
- **Pre-registered divergences from Python** (all are rejections): lone-surrogate escapes,
  float literals that overflow to infinity (`1e400`), a UTF-8 BOM, CESU/invalid UTF-8, and
  any input past its limits. Turn such a rejection into a quarantined record plus an
  alert, never a silent drop.

## 5. Storage (`spud-store`): the lock rule

Opening and closing a raw descriptor on a live SQLite file can corrupt it. **Closing any descriptor on a database inode drops every POSIX lock that
process holds on it.**

- Only `spud-store` opens database paths. Name databases with `DbPath::new(abs_path)`.
  Open with `open_rw(&path, &OpenOptions::…)` or `open_ro`. `Db` derefs to
  `rusqlite::Connection`; use `db.immediate()` for `BEGIN IMMEDIATE`.
- **Never** call `std::fs::File::open`, `std::fs::read`, `std::fs::copy`, `OpenOptions::open`
  or similar on a database path or its `-wal`/`-shm`/`-journal` files. Copy databases with
  the SQLite online backup API (`rusqlite::backup`, enabled). Hash immutable segments with
  `spud_store::fs::read_private_file_bounded`, which refuses inodes open as a database in
  this process.
- Profiles:
  - `OpenOptions::rust_owned()`: WAL, synchronous FULL, foreign keys ON, 3 s busy timeout.
  - `OpenOptions::python_shared()`: **DELETE journal**, FULL, foreign keys OFF, 3 s.
    Required for every database that Python also opens during the transition. Python
    retention requires DELETE journals.
  - `OpenOptions::read_only()`: `query_only`, never creates.
  - Optional fields: `max_bytes` (`max_page_count` budget, refused if already exceeded),
    `cache_size_kib`, `create_parent_dirs` (0700).
- Opening hardens the connection: defensive mode, no double-quoted string literals,
  `trusted_schema` OFF, `mmap_size` 0, no attach-create, NOFOLLOW, no URI filenames, and an
  identity re-check after open. Existing files must be regular, owned by you, mode 0600
  (read-write) or 0600/0400 (read-only), with one link, in an owner-only parent directory.
- Migrations: `spud_store::migrate::migrate(&mut db, &[Migration{version, name, sql}], now)`.
  These are forward-only, use one transaction, record sha256 in `schema_version`, and set
  `user_version`. **Never migrate a Python-shared database.** Python's schema checks reject
  unknown tables (`ledger_history.schema`). Verify the Python schema read-only instead.
  Migration 0001 for a ported store adopts the Python DDL byte-for-byte.
- `Db::attach(&cold, "cold", &opts)` replaces Python `retention.private_file`. Aliases are
  constants (`[a-z_]{1,32}`).
- Private files: `spud_store::fs::{create_private_file_excl, write_private_file_atomic,
  read_private_file_bounded, open_private_append, ensure_private_dir, check_private_dir,
  sync_dir}`. Root-owned config: `read_trusted_config(path, max) -> (bytes, sha256)`.
- **Tests:** `tempfile::tempdir()` makes **0755** directories, which spud-store correctly
  refuses. Use:

  ```rust
  use std::os::unix::fs::PermissionsExt;
  let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir()?;
  ```

- `rusqlite::Connection` is `Send` but not `Sync`. Under tokio, run SQLite in
  `spawn_blocking` (or on a dedicated thread) with one `Db` per thread.

## 6. Logging, config, async, HTTP, TLS

- **Logging:** `tracing`. Binaries install `tracing-subscriber` with the JSON formatter and
  `EnvFilter` (`RUST_LOG`), writing JSON lines to stderr for journald. Fields are codes,
  digests and counts. Executors do not use `tracing-subscriber`, because it pulls in
  serde_json; they print one line per event to stderr, containing codes only.
- **Config:** TOML under `/etc/spudguard/<role>.toml`, plus the design's JSON registries
  (`/etc/spudguard/{inventory,policy,routes,sensors,notify}.json`). Read once at start
  with `spud_store::fs::read_trusted_config` (bounded, root- or self-owned, not
  group/world-writable). Use `#[serde(deny_unknown_fields)]` and record the returned
  sha256 in every case and receipt. The path is configurable for tests.
- **Async:** manager services use tokio multi-thread with explicit `worker_threads`. The sensor
  uses current-thread plus at most 2 blocking workers. Use bounded channels only, and put a
  timeout on every I/O.
- **HTTP server (console):** axum 0.8 with maud. Bind to loopback only. Use tower-http
  `RequestBodyLimitLayer` and `SetResponseHeader` (CSP `default-src 'none'`, no
  framing). No client JavaScript. The console displays state and holds no authority.
- **HTTP client:** reqwest 0.13 with `rustls-no-provider`. You **must** build clients with
  `.tls_backend_preconfigured(rustls_client_config)`, where the config is built from
  `rustls::crypto::ring::default_provider()`, or install that provider first; otherwise
  reqwest panics. Also: `.no_proxy()`, `redirect(Policy::none())`, connect and total
  timeouts, and response bodies read in chunks up to a byte cap. Inference endpoints are
  literal local IPs only (Python `LocalModel`).
- **TLS:** rustls (ring) with TLS 1.3 only
  (`builder_with_protocol_versions(&[&rustls::version::TLS13])`), mTLS for the sensor, and
  SPKI pinning through custom verifiers that wrap `WebPkiServerVerifier`. Use `rcgen` only
  in tests and `spudctl pki`. Read PEM with `rustls::pki_types::pem::PemObject`; the
  unmaintained `rustls-pemfile` is not a dependency.

## 7. Testing

- A test ported from the earlier Python implementation keeps that test's name and says so
  (`/// Ported from test_defense.py::test_duplicate_json_and_nonfinite_values_refused`).
- Add `proptest` property tests for every parser and serializer (no panic on arbitrary
  bytes, round trips, limits) and for state machines where useful.
- Tests are hermetic: no network, no host access, temp dirs only (0700, see §5), and no
  sleeping-based timing. Inject a clock (pass `now`).
- Safety tests run with zero retries. Never weaken a safety property to make a test
  pass.
- Python parity vectors for proto live in `crates/spud-proto/tests/vectors/` (generator,
  sources and hashes in `SOURCES.txt`). The comparison with Python itself is opt-in:
  `SPUD_ORACLE=1 SPUD_ORACLE_CASES=100000 cargo test -p spud-proto --test python_oracle`.

## 8. Toolchain and dependency facts

- **Crypto stack.** The RustCrypto crates are pinned to the stack that `ssh-key 0.6.7`
  uses: `sha2 0.10`, `hmac 0.12`, `ed25519-dalek 2.2`, `p256 0.13`, `signature 2.2`,
  `rand 0.8`, `getrandom 0.2`. This keeps key and signature types interoperable and
  avoids two crypto stacks. Newer majors exist (sha2 0.11, ed25519-dalek 3, p256 0.14,
  signature 3, rand 0.10, getrandom 0.4); revisit when ssh-key 0.7 is stable.
- Bundled SQLite is 3.54.1 (libsqlite3-sys 0.39.1). It is compiled with
  `SQLITE_DEFAULT_FOREIGN_KEYS=1` and `SQLITE_USE_URI`; spud-store sets foreign keys
  explicitly per profile and only accepts absolute paths.
- `panic = "abort"` is **not** set in the release profile. Do not rely on `catch_unwind`.

## 9. Site configuration: no lab data in the tree

The source is public. Nothing that names a real machine, account, address, key fingerprint or
install path may appear under `rust/`: not in code, comments, fixtures, vectors or data files.

- Site facts (collector label, host enrollment, routine-retention bindings, flow networks and
  administrators, console desk target and descriptions) are typed, validated sections loaded
  once at startup from the operator's private `spudguard-site.toml` (`spudd --site PATH`;
  directory `0700`, file `0600`). `site.example.toml` documents every key with `example.test`
  names and RFC 5737 addresses.
- **Fail closed.** The `Default` of every site type is unconfigured and binds nothing, so an
  install without a site file retains no routine records (events go to review), labels no
  hosts and offers no response-desk target. Never add a default that names a real machine.
- Tests and fixtures use `example.test` names and `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`. Crates expose a `testing` module with such a site.
- Vector generators take identities from a private JSON/constants and substitute example
  values before writing anything under `rust/`.
- `crates/spud-core/tests/no_lab_data_in_public_tree.rs` enforces this. Generic checks (RFC 1918
  addresses, MACs, `/home/<user>` paths) always run; a private pattern file and
  the values in `spudguard-site.toml` add the operator's own patterns when present.
