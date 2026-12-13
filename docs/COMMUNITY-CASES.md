# Share sanitized cases

Every home lab and small network is different. Each one runs its own mix of benign software, backup
jobs and admin routines, and each one meets real attackers in its own way. A case that SpudGuard got
wrong on your network, or got right in an interesting way, can teach it something that helps every
other operator.

This guide explains why to share a case, what sharing does and does not do, how to export one case
or a batch of up to 5,000, and the two ways to send them.

## Why share sanitized cases?

Cases contributed by the community, once a maintainer has reviewed them, can improve:

- **Compiled detection rules.** A false positive from your network may show a signal that needs less
  weight, or a pattern that needs an exception.
- **Routine baselines.** Common admin routines, such as nightly backup verification or package
  updates, can be recognised as routine everywhere.
- **Action playbooks.** A real outcome shows whether a proposed step was too strong, too weak or
  missing. See [Scenario action playbooks](SCENARIO-ACTION-PLAYBOOKS.md).
- **Open benchmark and training suites.** Reviewed cases can become regression fixtures and open
  evaluation sets that anybody can run against a model or a rule change.

## 100% opt-in, zero phone-home

**SpudGuard never uploads a case.** It has no automatic telemetry and no hidden reporting channel.
A case leaves your network only when you do all of these yourself:

1. On a case page, open **Prepare a case for sharing**, pick the contribution type and your
   ruling, and add your own private terms (names the scrubber cannot know). The console builds a
   `spudguard.community-case.v1` bundle and shows its scrubbed preview, a tally of what was
   replaced and a review checklist.
2. Inspect the preview **line by line**.
3. Download it as `.json` or `.md`. Each download is the exact text of the preview, bound to its
   `bundle_sha256`: if the case changed in the meantime, the download is refused and you build the
   preview again.
4. Open a GitHub issue or pull request and paste or add the file.

**Many cases at once.** The **Community batch share** card on the case list
(`/case-list#community-batch-share`) builds one `spudguard.community-case-batch.v1` file of **1 to
5,000** cases (500 unless you choose otherwise): the newest matching cases from the hot queue first,
then from the case archive. It is a `.jsonl` file: one header line, then one sanitized case per line.

- **One salt per batch.** Every case in the batch uses the same new random salt, so a machine keeps
  the same `host-` pseudonym on every line of that batch. Two batches use different salts and cannot
  be linked to each other.
- **Fail closed, three times.** Each case goes through the single-case scrub and check, then its
  finished line is checked again, then the whole assembled file is checked once more. A case that
  still holds a known value, or that shows another case's names, is left out and counted, never
  shared.
- **Bounded.** The file is at most 16 MiB. Cases that would not fit are left out and counted, never
  cut in half.
- **Preview, then download.** The console shows the header line and the first three cases to read.
  The download is the exact reviewed file, kept only for your signed-in session for 15 minutes and
  checked again when you download it. Nothing is uploaded.

Batch export needs the same two switches as a single case. Read the preview and spot-check the file
itself before you share it: with thousands of lines, also search it for your own names and
addresses.

**Status in 1.0.0.** One-click sanitized case sharing ships in 1.0.0 and is **off by default**. It
needs a signed-in operator (a sign-in from the last 14 days) and two switches: `allow_case_export =
true` in the console's file and `allow_console_exports_and_verify` in the manager's site file
(`[console_changes]`). Nothing is sent, stored or uploaded by the console: the bundle exists only in
your browser until you post it. The older sanitized export
(`spudguard.sanitized-incident-export.v1`, JSON or HTML) is still there for your own records; it
keeps the case ID and the evidence digest, so do not share it as it is. See
[Optional configuration](public/CONFIGURATION.md).

## What automatic sanitization removes

The sanitizer replaces identifying values before it writes anything, then reads the finished
document once more and **refuses to hand it out if a known value survived** (it fails closed). Each
bundle uses a new random salt, so two bundles from one site cannot be linked. The site's own names
(enrolled machines, the collector, the manager, allowlisted machines and network hosts) are added to
your private terms automatically.

| Removed or replaced | How |
|---|---|
| Private and public IP addresses | Replaced by a pseudonym or a marker |
| MAC addresses | Replaced by a marker |
| Host names | Replaced by salted pseudonyms such as `host-` plus eight hex digits. A new random salt is used for every export, so pseudonyms cannot be matched across exports |
| User names and home directory paths | Replaced by `user-` pseudonyms or a marker. Home paths are caught quoted or unquoted, including folder names with spaces (`/home/…`, `/Users/…`, `C:\Users\…`) |
| Private and internal domains (`.intranet`, `.localdomain` and the like), e-mail addresses | Replaced by a marker |
| SSH keys, Bearer, API and forge tokens (`ghp_`, `github_pat_`, `sk-`, `xoxb-` and the like), long hex secrets | Replaced by a marker |
| Exact timestamps | Coarsened to a UTC date at most |
| Raw site case IDs and evidence digests | Dropped. The bundle carries a salted `case-` pseudonym instead |

This scrub belongs to export and sharing. Inside your own site, the review lines and an advisor you
ask on purpose see a case's full network detail (addresses, offline IP location, ports, processes)
with only secrets masked; none of that leaves in a shared case or batch.

**What it cannot do:** recognise a private name that nobody listed. A host or account that appears
only in free text, such as a model's summary or your own notes, can stay. That is why the line-by-line
review is required, every time.

## Two ways to contribute

### 1. GitHub issue (easiest, about a minute)

Use the **Share a Sanitized Case** form,
[`community-case-share.yml`](../.github/ISSUE_TEMPLATE/community-case-share.yml). Pick the
contribution type and your ruling, paste your reviewed export, and tick both confirmations: that you
checked every line for private data, and that you contribute the case under the repository's
licence. You do not need Git.

### 2. Pull request to `community-cases/`

Add your reviewed `.json` file to the matching folder under
[`community-cases/`](../community-cases/README.md), named `YYYY-MM-<short-slug>.json`, and complete
the community case checklist in the [pull request template](../.github/PULL_REQUEST_TEMPLATE.md).
A batch export of up to 5,000 cases is too large for an issue form: add it the same way, as one
`.jsonl` file named `YYYY-MM-<short-slug>.jsonl`.
The [folder guide](../community-cases/README.md) lists the folders, the naming rule and the privacy
checklist.

Either way, use synthetic values wherever you add or edit text by hand: reserved documentation
addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` or `.example.test`
names.

## What happens next

1. **Privacy check.** A maintainer verifies that no private data remains. A submission that still
   holds a real value is hidden and you are asked to resend it. Nothing from it is used.

   > **A public GitHub issue stays public until it is deleted.** Anyone can read it, and copy it,
   > from the moment you post it, and notification emails may already have carried it. Hiding or
   > deleting it later cannot recall those copies. Always inspect the sanitized export yourself
   > before you post it.
2. **Triage.** The case is confirmed as a false positive, a routine pattern, an attack pattern, a
   playbook outcome or verdict feedback.
3. **Learning.** Validated patterns become regression fixtures, routine rules or playbook
   improvements, each through a normal reviewed pull request. A case never changes behaviour on its
   own.
4. **Credit.** Contributors are credited in the change that uses their case, if they want to be.

## Related guides

- [Contributing](../CONTRIBUTING.md#share-sanitized-cases)
- [Scenario action playbooks](SCENARIO-ACTION-PLAYBOOKS.md#share-your-playbooks)
- [Network host quarantine](NETWORK-HOST-QUARANTINE.md)
- [Security policy](../SECURITY.md): report vulnerabilities privately, never as a case
