# Phone passkeys: setup preview

Passkeys are not available in production yet. Keep your current approval method.
The separate approval page is built for testing. The operator console cannot approve containment.
Do not expose the console to the internet.

A passkey needs a real HTTPS name that your phone trusts. An IP address or a
certificate warning is not enough. Keep the name stable. Changing it can make an
existing passkey unusable. This release requires the normal HTTPS port, 443.
Use the exact same host name for the page and its RP ID. Do not include a port,
path or trailing slash in the configured origin.

Choose a certificate route during a separately reviewed installation:

- A free dynamic DNS name with Let's Encrypt DNS validation. DNS validation can
  prove control without opening your home web server to the internet. Your DNS
  provider must support the validation process. Renewals need maintenance and
  any DNS API credential needs protection. Public certificate logs reveal names.
  Keep the page and console private on the LAN. A public DNS name does not
  require a public web listener.
- Tailscale HTTPS names. This can simplify names and trusted certificates if you
  already use Tailscale. The phone needs access to your private tailnet. You
  depend on its account, naming and certificate service. Keep access private;
  do not enable Funnel. The console stays private on the LAN.
- Your own certificate authority installed on the phone. This avoids relying on
  a public certificate service. You must protect the CA key, install its trust
  correctly on every phone, and maintain renewals yourself. A mistaken CA trust
  can affect more than SpudGuard. The console stays private on the LAN.

SpudGuard does not generate certificates or request them. A local reverse proxy
serves the approval page over HTTPS. Its administrator installs the certificate
and key and restarts it to load replacements. The frontend listens on loopback.
Never send an untrusted certificate warning past the phone.

## Register during testing

In the node root Shell, generate a fresh challenge:

```
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Keep that original line in the Shell. Open the private approval page on your
phone. Enter the line under Register. Create the passkey. Copy the result as one
line, then paste it into the registration validator's standard input in the
node Shell. Use your own name and the original challenge in this command:

```
sg-verify --validate-passkey-registration example.test https://example.test CHALLENGE device
```

Use `synced` instead of `device` only for a separately chosen synced credential.
End input with EOF. The validator prints proposed public pins. It does not
activate anything. A root administrator must review and pin them manually in
`/etc/spudguard/passkeys.json` during a separately reviewed setup. Do not put
passkey-device or passkey-synced in production config. They still refuse.
The page never writes config. Registration alone does not prove key possession;
a first signed assertion is still needed. Backup mode comes from the actual
credential, not a promise made by the page. Some phones cannot create a
device-bound credential. No attestation claim is made about the hardware.

## Approve during testing

Read the complete exact manifest on the page: target, action, duration, digest
and deadline. Check the node's independent notification too. Then use the phone
prompt. **The phone prompt shows the site name, not the action.** A compromised
page can lie about what it asks you to sign. Cryptographic action binding does
not solve that display problem. A signature for one digest cannot approve a
different manifest. The node queues its own real manifest on admission before
issuing a ticket. Queueing is not proof of phone delivery. Without qualified
independent delivery, that second check is unproven.

The current preview discards admission tickets. Courier hand-off to the applier
is unfinished. A success message does not prove effects. Never retry an uncertain
submission blindly. Ask the node operator to inspect its retained evidence.

If you lose your phone, use the existing node root Shell release procedure.
Leases also expire. Protect your sync account if you chose synced passkeys.
There is no protected runtime passkey replacement or recovery-code workflow yet.
Do not delete counters, nonce records or journals. Keep your current working
method until recovery has been reviewed and tested.

## Before availability can change

- [ ] Test a real HTTPS origin on iPhone Safari and Android Chrome, including
  registration export, trusted Shell import, first assertion and cancellation.
- [ ] Test actual device-bound and synced credentials separately. Confirm backup
  flags and that a mismatch refuses without fallback.
- [ ] Test a YubiKey over NFC, including PIN/user verification and counter behavior.
- [ ] Test browser clientDataJSON with unknown keys. Keep duplicate-key,
  cross-origin and topOrigin refusals. Preserve the raw signed JSON bytes.
- [ ] Prove exact-action admission, action swaps, replay, expiry, restart, counter
  persistence, nonce/ticket custody and courier/applier completion as separate UIDs.
- [ ] Prove the independent node notification reaches the phone with the real
  target/action, including interruption recovery and queue failure refusal.
- [ ] Qualify HTTPS renewal/restart, private access, lost-phone recovery, protected
  pin replacement and Shell document confirmation with the full 24-hour wait.

Software tests cannot prove browser prompts, phone compatibility or NFC behavior.
There is no availability override in this preview.

## Pending action visibility

Anyone who can reach the passkey page can read `/pending`. This exposes the
pending action, including its manifest. The page has no separate read login.
Keep the page private. Do not expose it to the public Internet or untrusted users.
