# Approval methods and qualification limits

**Keep containment off. Stage A3 hardware-key approvals and Stage A4 isolated drills remain unqualified.**
This page describes available code and the intended policy after qualification. The console explains
the choices but cannot change them.

Grades express a design judgment. They do not certify a device or qualify an installation.
An admin unlock cannot approve containment. Phone passkeys are a preview only.

| Method | Grade | Why | Code available | May start quarantine after qualification? |
|---|---|---|---|---|
| Two hardware keys | A | The key never leaves the device. It is not free. | Yes | Yes |
| One hardware key | A- | Rule changes rely on Shell access instead of a second key. The optional document wait adds a second chance. | Yes | Yes |
| Passkey on one device | A- | No server secrets. A phone has a bigger attack surface. | Not available yet | When built |
| Synced passkey | B+ | Your Apple or Google account becomes part of security. | Not available yet | When built |
| SSH key on a computer | B | No server secrets. The key sits on a general-purpose computer. | Yes | Yes |
| Code per node | B | One hacked node cannot approve on others. You need many app entries. | Yes | Yes |
| Two codes with approver | B- | Easy to use. The approver holds secrets valid across every node. | Yes | Yes |
| Printed code list | C | Recovery only. Codes are not tied to one action. | Yes | Never |

Unavailable choices cannot be selected. Printed codes may only
release or replace a lost method. They must never start or renew quarantine.

Only one action method can be active today. Printed recovery is separate.
With several enabled action methods in future,
the network grade is the lowest grade among methods allowed to approve that
action. A hardware key plus printed recovery codes is A for starting or
renewing quarantine, and C for release or replacing a lost method. Recovery codes
do not lower the starting grade because they cannot start anything. With no
method allowed for an action, its grade is unknown, not A. These calculations
include future methods for policy modelling; they do not enable them.

A change needs approval using your current method. Moving to a lower grade also
needs a full 24-hour wait. There is no method-change command yet. Do not edit the
config to bypass approval. Same-method lost-credential replacement uses the explicit root-terminal
printed recovery process below, with durable notification and a full-day wait.
Passkeys are outside that replacement scope.

The console's read-only setup page shows the menu. It says unknown when the
active method is not connected. On a node, `spudctl approval-methods` can show
the locally configured method and grade. That does not prove it is ready to use.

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

## The document wait

A valid approval takes effect at once. Confirming the registry and policy with
your current method makes them active immediately, and replacing a credential
while you can still approve with it is also immediate. An alert goes out either
way.

If you want a second chance to stop a bad change, set `document_wait_seconds` in
`quarantine.json`, for example `86400` for a day, up to seven days. The wait then
applies to every document confirmation, survives restarts, and blocks new
containment until it ends. The cost of leaving it off is that someone with a
root terminal and a valid approval can change the target list with no delay.
The denylist, per-action approvals and caps still apply either way.

Two cases always wait the full 24 hours, because nobody has proved they hold the
current credential: printed-code replacement of a lost credential, and
`--enroll-totp --reset`. Two hardware keys still use the signed document delay.

## Phone passkeys

Phone passkeys are the planned main free choice. One credential can serve the
network. Nodes keep only its public key. Passkeys remain unavailable today.
The node verification core exists. A separate approval-page preview exists; HTTPS setup and phone qualification remain open.
The operator console cannot submit a containment approval.

“Passkey on one device” requires a device-bound credential. “Synced passkey” is a
separate choice. It extends trust to the sync account and its devices. A failed
check never tries the other choice. Both require user presence and verification.
No attestation is required for the free default. The core does not certify the
phone model or prove that a key never left a device.

Before these rows can be selected, the page, HTTPS, trusted registration and
guarded selected-method dispatch must be reviewed and qualified. Document
confirmation requires Shell presence, notification and any configured document wait. Real phone,
browser, replay and recovery qualification is still needed. The current working
free method remains code per node. Do not change config to bypass availability.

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
