# Contributing to SpudGuard

Thank you for looking at SpudGuard. It is a free, open-source home network
defense system written in Rust. This guide covers 1.0.0. Some
parts are still being built, and interfaces can change between releases.
Contributions of code, reading and bug reports are all welcome.

Found a security problem? Please do not open a public issue. Report it privately,
as the [security policy](SECURITY.md) describes.

## Building and testing

You need Rust 1.99 or newer. Build and test from `rust/`, the workspace root, with
plain cargo commands:

```sh
cargo build --locked
cargo test  --locked
```

To work on one crate at a time:

```sh
cargo build -p <crate> --locked
cargo test  -p <crate> --locked
cargo clippy -p <crate> --all-targets --locked
```

Run formatting checks with `cargo fmt --check` before proposing a change.
Use synthetic inputs. Some tests need local sockets, namespaces or other operating-system
features. Record any skipped or unqualified checks. If your change touches a parser,
serializer or state machine, add tests for it, including tests that bad input
is rejected and leaves earlier valid state intact.

## The no-unsafe rule

All code must be safe Rust. `unsafe` is forbidden everywhere except one small
boundary crate, `spud-sys`, that wraps Linux system calls, and even there it is
kept as small as possible. Do not add `unsafe` blocks, `unwrap`, `expect`, `panic!` or
unguarded indexing on paths that handle input from outside the process. If a
change seems to need `unsafe`, raise it in an issue first.

## No lab or personal data in the tree

The source is public. Nothing that names a real machine, account, address, key
fingerprint or install path may appear in code, comments, fixtures or test
data. Do not commit anything from your own home network or anyone else's.

Use placeholder identifiers instead:

- Host and account names under `example.test`, such as `node-a.example.test`.
- Addresses from the documentation ranges, especially `192.0.2.x`
  (192.0.2.0/24), and the other reserved ranges `198.51.100.0/24`,
  `203.0.113.0/24` and `2001:db8::/32`.
- Synthetic keys and fingerprints, never real ones.

Site-specific configuration belongs in a private file on the operator's
machine, not in the repository. The example configuration under
`rust/site.example.toml` shows the expected shape.

## Tests are required

Every change needs tests. A fix for a bug needs a test that fails before the
fix and passes after it. A new feature needs tests for both the behaviour and
the rejection of wrong input. Safety properties, such as the human-approval
checks and quarantine expiry, are never weakened or skipped to make a test
pass. If you cannot test something, say so in your description rather than
leaving it untested in silence.

## Clean-room rule

Do not copy code from other projects, and do not paste rule text from upstream
sources. This applies especially to GPL-licensed projects: their code cannot be
accepted into an Apache-2.0 project.

Write contributions from scratch, from the project's own documentation, specs
and existing code. Reading and describing publicly documented behaviour is
fine; copying implementation or detection-rule text is not. If you have
accidentally included third-party code, remove it and say so before
submitting.

### Provenance: what to add with a new source file

The clean-room rule is backed by a written record, and a test fails without it
(`cargo test -p spud-core --test provenance_check`).

- Every crate has a `PROVENANCE.json` with one entry for each `.rs` file in the crate
  (`src/`, `tests/`, `examples/`, binaries). Add an entry when you add a file.
- `rust/specs/ADOPTIONS.json` lists the decisions for capabilities taken from outside
  projects: `implement`, `defer` or `not adopted`. If your file implements such a
  capability, list its id in `adoption_ids`. A file may only name an adoption whose
  decision is `implement`. If you want to take something that is not listed, propose the
  entry first; do not add an id to your own file to make the test pass.
- Fields of an entry: `path` (relative to the crate), `adoption_ids` (empty if the file
  is your own design), `specs` and `standards` (specifications, RFCs or other public
  standards you wrote from), `task` (the task or change and how you know it), `commit`
  (the commit that introduces the file; use `uncommitted` until it exists, then fix it),
  `writer_model` (who or what wrote it, or `not recorded`), and `attestation`.
- `attestation` is `no session exposure` only when the record shows the writing session
  never read analysis material about the outside project. Otherwise write `not recorded`.
  Never write more than the record shows. The phrase does not mean "no upstream
  exposure", and none of this is legal advice or a legal clearance. It lowers risk and
  makes the history auditable.
- Optionally, add `//! adoption: <id>[, <id>]` as a leading doc-comment line. If present
  it must match the entry and the check enforces it.
- Do not put host names, addresses, account names or private paths in these files.

## Licence

SpudGuard is licensed under the [Apache License 2.0](../../LICENSE). By contributing, you agree
that your contribution is licensed the same way.
