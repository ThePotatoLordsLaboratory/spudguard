# Community cases

Reviewed, sanitized cases shared by SpudGuard operators. Maintainers turn validated cases into
regression fixtures, routine rules, playbook improvements and open evaluation sets. Read
[Share sanitized cases](../docs/COMMUNITY-CASES.md) first. If you do not use Git, the
[Share a Sanitized Case](../.github/ISSUE_TEMPLATE/community-case-share.yml) issue form is easier.

## Folder layout

| Folder | Holds |
|---|---|
| `false-positives/` | Safe activity that SpudGuard flagged: what it was and why it is benign |
| `true-attacks/` | Confirmed attacks or clearly suspicious behaviour, with the signals that showed it |
| `routine-patterns/` | Common admin or software routines that should be recognised as routine |
| `playbook-outcomes/` | What a proposed action or quarantine did in practice, and what should change |

Create the folder in your pull request if it does not exist yet. Feedback on a model's verdict goes
in the folder of the case it concerns.

## Naming

Name each file `YYYY-MM-<short-slug>.json`: the year and month only, then a few lowercase words
joined by hyphens, for example `2026-11-nightly-backup-verify.json`. A batch export uses the same
rule with `.jsonl`, for example `2026-12-backup-window-false-positives.jsonl`. Never put a host name,
user name, address or site name in a file name.

## Schema

Each file is one JSON document with `"schema": "spudguard.community-case.v1"`, exactly as the
console's **Prepare a case for sharing** step on a case page downloads it (**Download .json**). That
step is off by default: see [Share sanitized cases](../docs/COMMUNITY-CASES.md) for the two switches
it needs.

A batch is one `.jsonl` file of `"schema": "spudguard.community-case-batch.v1"`, exactly as the
**Community batch share** card on the case list downloads it: one header line, then one
`spudguard.community-case.v1` case per line, 1 to 5,000 cases and at most 16 MiB. Put a batch in
the folder that fits most of its cases. Do not reformat the file beyond removing values:
maintainers compare it with the format.
Never send the older `spudguard.sanitized-incident-export.v1` export as it is: it keeps the case ID
and the evidence digest.

## Privacy checklist

Check every box before you open the pull request. One real value means the file cannot be used.

- [ ] I read every line of the file, including model summaries and free-text notes.
- [ ] No real host names, domains, IP addresses, MAC addresses or user names remain.
- [ ] No file paths contain my user name or home directory.
- [ ] No SSH keys, passwords, Bearer, API or GitHub tokens, or other credentials remain.
- [ ] No exact timestamps, raw site case IDs or evidence digests remain.
- [ ] Any value I added by hand uses reserved documentation addresses (`192.0.2.0/24`,
      `198.51.100.0/24`, `203.0.113.0/24`) and `.example` or `.example.test` names.
- [ ] I agree to contribute the file under the repository's [licence](../LICENSE).

For a vulnerability in SpudGuard itself, follow the [security policy](../SECURITY.md) privately.
Never submit it as a case.
