# Optional controls in v1.0.0

Start with [one sensor and the loopback console](GETTING-STARTED.md). All examples here are
fragments. Merge a table into its existing definition only once. Leave capabilities off until
the local accounts, paths, network policy and rollback are ready. The parsers reject unknown keys.

## Admin unlock

Use the live `spudd console` service with `operator_store` and `change_inbox`. Configure one or
more of `admin_key_file`, `admin_totp_file` and `admin_ssh_keys_file` as shown in
[the console example](../../rust/console.example.toml). Use a private directory outside manager
state, mode 0700, with files mode 0600. Run **one** matching initializer as the console account
in a private terminal. Save the generated credential securely. Keep screen recording off.

```sh
spudd console-admin-init --config /etc/spudguard-shadow/console.toml --admin-key --generate
```

For an authenticator instead, use the following after configuring its file.

```sh
spudd console-admin-init --config /etc/spudguard-shadow/console.toml --totp --qr
```

The first stores a salted PBKDF2-HMAC-SHA256 verifier with 600,000 rounds. The second produces
a **secret** QR. Once a six-digit RFC 6238 time step has been accepted, earlier or equal steps
are refused. For SSH, list supported public keys, including supported hardware-backed keys, and
sign the session challenge. Never copy a private key to the console.

Sign in, unlock in Settings, submit one change and check the manager’s recorded result.
The unlock stays on for that device until you lock it, sign out, revoke the device or the session
expires, up to the 14 days of a sign-in. Lock it again when finished.
This grants no approval rights and does not qualify Stage A3.

## Manager settings

In [the site file](../../rust/site.example.toml) the optional switches belong to separate tables.
The example leaves all optional permissions off.

```toml
[ai_layers]
enable_hybrid_line1_guard = false
enable_scenario_playbooks_shadow = false

[console_changes]
inbox = "/var/lib/spudguard-shadow/console/console-changes.sqlite"
allow_model_changes = false
allow_ai_layer_toggles = false
allow_external_models = false
allow_playbook_packs = false
allow_quiet_hours = false
allow_line3_agent = false
allow_ops_announcements = false
allow_routine_drafts = false
allow_console_exports_and_verify = false
```

Match `inbox` to the console’s `change_inbox`. Where needed, both processes must use the same
private `model_keys_dir` outside manager state. Keep the directory free of symlinks.
A model change depends on a working review profile, permits and budget. A test result does
not qualify a model for decisions. A submitted request may be refused or rolled back.

- **Playbooks** accepts TOML or JSON up to 64 KiB. Review the dry-run diff before requesting a pack.
  The manager checks the content digest and limits. Check the [shadow boundary](../SCENARIO-ACTION-PLAYBOOKS.md) before interpreting a saved pack.
- **Away and Maintenance** record time-bounded context. Confirm the target and end time. These windows do not disable detection.
- **Routine drafts** retain a proposal for review. No automatic rule edit follows. The pending-drafts viewer is planned.
- **Add a sensor** prepares an enrollment sheet. Verify the gateway pin independently and enroll the device separately.

**Offline IP location (optional).** Without any setting, every address gets its scope (LAN, Tailscale
or CGNAT, loopback, site inside, public), its IANA region and the usual service of its port. To add
country, region, city and AS, put your own MaxMind or DB-IP `.mmdb` files (City or Country, and
ASN) in a folder and name it in the site file:

```toml
[geoip]
dir = "/var/lib/spudguard/geoip"
```

The files are read locally, read-only and size-bounded; links are refused and nothing is looked up
over the network. The review lines and the console then show the place and AS of each address.

## Console bridges and egress

The live console has its **own** controls. Do not rely on a disabled manager inbox switch to
prevent a direct test, export or network call. Leave the corresponding console setting absent
and retain the service network restrictions until the feature is required.

| Console configuration | Effect when configured |
|---|---|
| `oauth_providers_file` with `allow_external_models` and `model_keys_dir` | Device sign-in for configured accounts |
| `allow_line3_agent_probe` and `model_keys_dir` | Test a Line 3 external agent with a signed connectivity request |
| `notify_config_file` | Send a labeled test through the configured notification service |
| `allow_case_export` | Export a case as JSON or HTML for your records (pseudonyms, case ID and evidence digest can still link them). With the site's `allow_console_exports_and_verify`, also **Prepare a case for sharing**: a scrubbed `spudguard.community-case.v1` preview, downloaded as `.json` or `.md`, and **Community batch share** on the case list: 1 to 5,000 cases (500 by default) as one `spudguard.community-case-batch.v1` `.jsonl` file of at most 16 MiB, one salt per batch, previewed before download. See [Share sanitized cases](../COMMUNITY-CASES.md) |
| `allow_line3_auto_decide` with `operator_store` and `answer_inbox` | **Ask Line 3 (Auto-decide)** on Needs you and on a case page, one case at a time, up to 240 an hour. With an external advisor in force, that case's `spudguard.escalation.v1` packet is sent: up to 2,400 characters per summary with the event, the sensor's evidence, nearby network records with full addresses, location, ports and processes, playbook facts and the Line 1 and Line 2 readings, with only secrets masked. The ruling is recorded as advice, never acted on |
| `geoip_dir` | A folder of offline `.mmdb` files (City or Country, and ASN) for the console's own case and traffic pages, when the site file names no `[geoip] dir`. Read once at start, read-only and bounded, links refused. **Settings → Inputs** shows what was found |
| `allow_quarantine_actions` with `operator_store` | **Actions & Quarantine**: Trial, Learning and Live, the emergency stop, network hosts, the allowlist, action playbooks and quarantine leases, each under a live Admin Mode unlock. Starts in Trial with an empty allowlist. See [Network host quarantine](../NETWORK-HOST-QUARANTINE.md) |
| `backup_dir` and optional `backup_posture_input` | Show confidence and perform a bounded read-only check of the newest backup |
| `sensor_gateway_host`, `sensor_gateway_port` and `sensor_gateway_key_sha256` together | Include the gateway connection details on a sensor setup sheet |

A successful notification test does not prove phone receipt. A successful backup check does not prove
restoration. Keep both case exports and enrollment sheets private until manually reviewed.

**Model accounts.** The catalogue has 38 entries, seven with account sign-in metadata. Local URLs,
API keys and enterprise credentials have distinct requirements. OpenAI API key support and ChatGPT
account registration are separate entries. The library implements device authorization and PKCE.
The console currently starts device flow only. A minimal private provider file can identify the
built-in GitHub device profile as follows. It remains unready until you supply your own registered
`client_id` in that table. Do not put a client secret in this file.

```toml
[[providers]]
id = "github_device"
```

Confirm the provider and destination before entering a short code. Treat stored tokens as secrets.
Sign-in, model discovery, a successful test and a live review are different results.
An external agent’s reply is advisory only. No automatic forwarding of cases is promised: a case
goes to an external advisor only when an operator asks Line 3 about it.

**Service restrictions.** The shipped manager permits Unix sockets only and the console permits
loopback IP traffic. Keep the manager isolated for local collection. An external integration needs
review of the specific calling unit, destination, DNS, TLS trust, credentials and data sent.
Do not remove the network deny rule globally. A narrowly scoped console drop-in for a single
approved HTTPS destination with an already working resolver has this shape. The address is reserved
for documentation. Replace it only in your private copy. Address filtering does not limit ports.

```ini
[Service]
IPAddressAllow=192.0.2.20/32
```

This does not give the manager network access. Check the effective unit and the service account’s
access from the service itself. Revert the specific drop-in if the test fails. Do not infer delivery
from a successful shell test. [Device access](DEVICE-ACCESS.md) covers the inbound route.

## Quiet hours

The notify file accepts a daily window in **UTC minutes**. This example holds routine messages
from 22:00 until 07:00 UTC. Verify daylight-saving changes yourself.

```toml
[quiet_hours]
enabled = true
start_utc_minute = 1320
end_utc_minute = 420
wake_on_high = true
wake_on_critical = true
```

When authorized, the console window takes precedence. Removing that override restores the file
setting. Critical, urgent system and test messages bypass quiet hours. Deferred rows become due at
the end of the window. Inspect the notification backlog and verify delivery separately.

## Inspect a black box

Use the [sensor example](../../rust/sensor.example.toml). Recording requires `[blackbox] enabled = true`.
Pulls additionally require `allow_pull = true` and an allowed source. Preserve the local size and
free-space limits. Configure the gateway’s top-level `pull_inbox_dir` for the same protected directory
that the requester writes. The gateway only reads tickets. Verify the service identities and file
access before trying a pull. Never share the entire manager state directory.

Run as the account that owns manager state. Set `SITE`, `STATE` and `PULL_INBOX` to the corresponding
private absolute paths. The first command is read-only.

```sh
spudd --site "$SITE" blackbox-storage --state "$STATE" --json
```

After confirming a fresh report, the following command **queues a request** and writes an audit record.
It neither clears the sensor nor proves the pull has completed.

```sh
spudd --site "$SITE" blackbox-audit --state "$STATE" --pull-inbox "$PULL_INBOX" --random
```

Use `--device` followed by the enrolled device ID instead of `--random` for a named inspection.
The default request covers the last 30 minutes, up to 1,024 records and 2 MiB.
The random picker filters for fresh reports, available capacity information, no pending pull and
the selected cooldown. It prefers never-audited sensors, then the least recently inspected half.
It samples uniformly inside the chosen group using operating-system randomness.

Read storage again after reconciliation. Check the reported time, completion status, findings and
chain coverage. Expiry, refusal, missing checkpoints or incomplete data require investigation.
A zero count on its own cannot prove integrity.

**Quiet-day policy is opt-in and off by default.** When enabled, the manager's tick runs at or
after 20:00 UTC, with no qualifying alert so far that UTC day (default threshold medium). It needs
positive attack-check coverage for the day: an unreadable check blocks the automatic audit and is
reported with a reason code. A manual audit already recorded that day counts. “Quiet” describes
the available alert records, not certainty about what took place. Until the brief receipt is
verified, read each audit's result yourself.
