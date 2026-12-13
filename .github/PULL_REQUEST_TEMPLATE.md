<!-- For vulnerabilities follow SECURITY.md privately first. Never put private lab data in a pull request. -->

## Summary

What changes, in a few sentences.

## Motivation

The problem this solves, or the issue it closes.

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation
- [ ] Community playbook or scenario pack
- [ ] Community case ([`community-cases/`](../community-cases/README.md))
- [ ] Network host quarantine backend or design ([guide](../docs/NETWORK-HOST-QUARANTINE.md))
- [ ] Integration (FXBot, OpenClaw, webhook, router or other)

## Verification

List the checks run, outcomes and any missing evidence. Use synthetic inputs only.

- [ ] New behavior has focused regression coverage or an explanation of the gap.
- [ ] I checked the relevant build, lint and test results and ran `python3 -I -B .github/scripts/check_doc_links.py`.
- [ ] I recorded provenance for new Rust files and respected third-party licences.

## Operator impact

Describe defaults, new data flows, permissions, upgrade compatibility and rollback.

- [ ] Missing facts still fail closed. Approvals, expiry, recovery and resource budgets remain explicit.
- [ ] Optional integrations stay off by default, and any data that leaves the machine is described above.

## Privacy and sanitization

- [ ] No real site values, secrets or private evidence appear in this change, its assets or commit history.
- [ ] Examples use only reserved documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` or `.example.test` names.
- [ ] No real IP addresses, hostnames, MAC addresses, user names, tokens, keys or screenshots of live systems.

## Playbook or scenario pack checklist

Delete this section if your change does not touch playbooks or scenario packs.

- [ ] The pack validates: the `/playbooks` dry-run diff accepts it, or `cargo test --locked -p spud-response` passes for a change to the compiled catalogue.
- [ ] The shadow-only boundary holds. Nothing proposes, enables or arms live containment.
- [ ] The pack only tightens: no lower severity floor, no added action, no longer effect and no shorter operator window.
- [ ] New scenarios are advisory and name no actions.
- [ ] Fixtures and examples are synthetic.

## Community case checklist

Delete this section if your change does not add a community case. See
[Share sanitized cases](../docs/COMMUNITY-CASES.md) and the [folder guide](../community-cases/README.md).
For a quick share without Git, use the
[Share a Sanitized Case](ISSUE_TEMPLATE/community-case-share.yml) issue form instead.

- [ ] Each file is in the right folder under `community-cases/` and named `YYYY-MM-<short-slug>.json`, or `YYYY-MM-<short-slug>.jsonl` for a batch export of up to 5,000 cases.
- [ ] I read every line, including model summaries and free-text notes.
- [ ] No real host names, domains, IP addresses, MAC addresses, user names, home directory paths, keys or tokens remain.
- [ ] No exact timestamps, raw site case IDs or evidence digests remain.
- [ ] I contribute the case under the repository's licence.

## Network host quarantine checklist

Delete this section if your change does not touch quarantine. See
[Network host quarantine](../docs/NETWORK-HOST-QUARANTINE.md).

- [ ] The infrastructure denylist is checked before anything else, and the allowlist stays empty by default.
- [ ] Every apply is read back, and release works on expiry and on the emergency stop.
- [ ] Sensor telemetry and the confined repair door stay open, and nothing else does.
- [ ] Nothing is enabled by default, and the change says what it has and has not been qualified on.
