# SpudGuard security policy

This policy covers the 1.3.0 source and its release packages. SpudGuard has had no independent security audit.
Keep it on networks you administer and retain your other defenses.

## Report privately

Use GitHub’s private vulnerability reporting. Open this repository’s **Security** tab and choose **Report a vulnerability**.
Use the private form that you and the repository’s security maintainers can see.
Keep details out of public issues, discussions, pull requests and chat.

If the button is missing, choose the **Bug report** form under **Issues**. Use the title
"Private report request" and write only “Please enable private reporting.” in the first box.
Leave all remaining text fields empty and confirm both privacy checkboxes.
That request is public. Wait for a verified maintainer to provide a private route before sending any detail.
Never put a vulnerability, log, affected version, screenshot or contact address in the public request.

In the private report, include the version or commit, the affected component, expected and observed behavior,
impact and a minimal synthetic example. Omit keys, credentials, sign-in codes, device labels,
case identifiers, raw evidence and personal details. Tell maintainers if a safe reproduction is unavailable.

Allow time to assess a fix before public disclosure. There is no paid bounty or promised response time.

## Release signing key

Signed releases are published on this repository's
[Releases page](https://github.com/ThePotatoLordsLaboratory/spudguard/releases). Each release's
`SHA256SUMS` is signed with one OpenSSH Ed25519 key, whose principal and namespace are both
`spudguard-release`.

- Fingerprint: `SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4`
- Its `allowed_signers` line:

```text
spudguard-release namespaces="spudguard-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHFZp2ve7ckZBnmjzUFW8F8mvTtDF33Sb1VY1Np3Khg5
```

The same fingerprint is printed in the `v1.0.0` release notes on the Releases page. Cross-check the
two before you trust a download. If they differ, do not install, and report it privately as above.
The exact commands are under [Verified release install](../../README.md#verified-release-install).

## What to report

- Unexpected access to sensor data, local stores, backups, secrets, reports or exported cases.
- Failures in authentication, request validation, provider boundaries or privileged approval checks.
- A change without authority, a quarantine outside the gates below, a lease that outlives its expiry or evidence whose integrity cannot be verified.
- Unsafe defaults, packaging defects and misleading setup instructions. Report third-party defects to the relevant project as well.

## Trust boundaries

The console is private and loopback-bound. It can record answers and request permitted changes.
**Admin Mode** unlocks protected settings on one signed-in device until you lock it or sign out.
A model or an external agent offers advice only. Off-machine services can see the data sent to them.

**Default: advisory only.** With `allow_quarantine_actions = false` (the default), or in **Trial** or
**Learning** mode, nothing blocks, quarantines or changes a host.

**Opt-in network host quarantine.** With `allow_quarantine_actions = true` and the site switched to
**Live**, quarantine is gated by the console's **Admin Mode** unlock, a per-host allowlist that is
empty by default, the **Protected infrastructure** denylist and a configured network host. In Live
mode, a Line 2 `suspicious` reading on a high or critical case for an explicitly allowlisted,
unprotected host can open a lease-bounded quarantine automatically. On an explicit operator press,
Line 3 may inspect the host and, where the playbook allows repairs, apply confined repair verbs with
exact-undo snapshots through the site repair door. **Emergency stop** halts every action playbook at
once and asks every network host to release its active leases.

**Keep `spud-execd` off.** The separate privileged host-containment crate stays off and unqualified: Stage A3 hardware-key approval and Stage A4 isolated containment drills are not complete.
TOTP admin unlock cannot substitute for the physical approval drill. Phone passkeys are preview only.
`exact_undo_fix` and `collect_evidence`: Stage A4 remains on HOLD. Offline library helpers require the applicable verified lease or Q2 hold and fresh owner hardware approval. No shipped program registers them. Autonomous enforcement remains disabled. That hold covers the `spud-execd` path only; opt-in network host quarantine is described above.
Keep both manager and gateway backups outside the running system. SQLite stores and backup bundles use owner-only OS permissions (`0600`/`0700`) rather than application-level database encryption; use full-disk encryption (LUKS) on hosts and backup volumes if physical disk theft is in scope (see [PRIVACY.md](../../PRIVACY.md)).

## Known dependency advisories

CI runs `osv-scanner` automatically against `rust/Cargo.lock` using `.github/osv-scanner.toml` on every push and pull request (and Dependabot checks weekly for Rust and GitHub Actions updates), so any new unreviewed advisory fails CI immediately. Automated lockfile scanners report three reviewed transitive upstream advisories in `rust/Cargo.lock`. Each has been verified against the compiled release binaries for both Linux targets (`x86_64` and `aarch64`):

- **`RUSTSEC-2023-0071` (`rsa 0.9.10`):** Listed in `Cargo.lock` as an optional dependency of `ssh-key`, but feature-gated out and not compiled into any shipped binary.
- **`RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`):** Affects only the opt-in AVX-512 backend, which is excluded at compile time on stable Rust (`x86_64` uses AVX2/serial; `aarch64` uses serial). Tracking upstream migration to `5.1.0+`.
- **`RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`):** Pulled in via `p256 0.13.2` and `ssh-key 0.6.7`. Shipped binaries use P-256 only for public-key signature verification (no production P-256 private-key signing or secret-scalar derivation). Tracking upstream migration to `p256 0.14` / `crypto-bigint 0.7.6+`.

Read the [README](../../README.md) for setup and current limits. The [Apache License 2.0](../../LICENSE) includes the warranty disclaimer.
