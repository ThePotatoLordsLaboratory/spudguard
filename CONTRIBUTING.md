# Contributing to SpudGuard

Start with the [contributor guide](docs/public/CONTRIBUTING.md). For a possible vulnerability,
use [private reporting](SECURITY.md). Keep sensitive details out of issues and pull requests.

1. Describe the expected behavior, scope and failure mode. Use synthetic records, reserved documentation addresses and fictional device names.
2. Write original code. Preserve attribution, document adoption decisions and add each new Rust source to the crate’s `PROVENANCE.json`.
3. Add focused regression coverage. Keep optional integrations off by default. Explain any changes to permissions, data leaving the system, state formats or rollback.
4. Review public prose, examples, file names, commit metadata and rendered graphics for identifying details. Use “sensor” for endpoints and exact identifiers for commands and configuration.

Run the applicable checks from the repository root. Report what ran, what failed and what still needs a suitable environment.

```sh
python3 -I -B .github/scripts/check_doc_links.py
umask 022
cd rust
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Want something added or improved?

> **Want something added or improved?** Open a pull request (or an issue) for any playbook, network-host driver, sensor collector, QR/hardware-key workflow, or fix you want to see — we'll review it and see what we can do!

The [things still needed after 1.0.0](README.md#things-still-needed-post-v100-roadmap) are a good place to start.

## Share your playbooks

Scenario playbooks, trigger patterns, custom packs and response runbooks from real operators make
SpudGuard better for everyone. Please share yours. There are two easy ways:

1. **Open a Playbook Submission issue** with the
   [Share or propose a playbook](.github/ISSUE_TEMPLATE/playbook-submission.yml) form. Describe the
   scenario, its signals and the shadow actions you propose, and paste a sanitized JSON or TOML pack
   if you have one. You do not need Git.
2. **Send a pull request** and complete the playbook checklist in the
   [pull request template](.github/PULL_REQUEST_TEMPLATE.md).

Either way:

- Use synthetic data only: reserved addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  and `.example` or `.example.test` names. Include no personal IPs, hostnames, MAC addresses or credentials.
- Keep the shadow-only boundary. A pack may only tighten the compiled playbooks, new scenarios are
  advisory, and nothing may enable live containment.
- Check a pack in the `/playbooks` dry run first. For a change to the compiled catalogue, run
  `cargo test --locked -p spud-response`.

What a pack may change is described in [Scenario action playbooks](docs/SCENARIO-ACTION-PLAYBOOKS.md#preview-a-custom-pack).

## Share sanitized cases

A real case, sanitized and reviewed, teaches SpudGuard about false positives, routine behavior,
attack patterns and playbook outcomes that no lab of ours will ever see. Sharing is opt-in:
SpudGuard never uploads a case. Read [Share sanitized cases](docs/COMMUNITY-CASES.md) first. With
`allow_case_export = true`, **Prepare a case for sharing** on a case page builds a scrubbed
`spudguard.community-case.v1` bundle, shows it for review and downloads it as `.json` or `.md`.
**Community batch share** on the case list builds one `spudguard.community-case-batch.v1` `.jsonl`
file of 1 to 5,000 cases with one salt for the whole batch. Then:

1. **Open a Share a Sanitized Case issue** with the
   [community case form](.github/ISSUE_TEMPLATE/community-case-share.yml). Paste your reviewed
   bundle and tick both confirmations. You do not need Git.
2. **Send a pull request** that adds one `.json` file under [`community-cases/`](community-cases/README.md),
   named `YYYY-MM-<short-slug>.json`, or one batch named `YYYY-MM-<short-slug>.jsonl`, and complete
   the community case checklist in the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
   A batch always goes this way: it is too large for the issue form.

Read every line of the export before you share it. The sanitizer refuses a value it knows about, but
it cannot recognise a private name that appears only in free text.

## Network host quarantine

[Network host quarantine](docs/NETWORK-HOST-QUARANTINE.md) ships in 1.0.0, opt-in with
`allow_quarantine_actions = true` and starting in Trial with an empty allowlist: Trial, Learning and
Live modes, protected infrastructure, the emergency stop, eight network host providers, four action
playbooks and Line 3's confined tools. A contribution to a provider driver must keep the protected
infrastructure check first, count a quarantine or a release only when the network host affirmatively
confirms it, keep the manager reachable, and release cleanly at the lease's end. Test it against
your own device in Learning before Live, and say which device and version you tested.

Contributions are licensed under the [Apache License 2.0](LICENSE).
