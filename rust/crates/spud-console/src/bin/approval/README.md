# Separate approval binary

`sg-approval` is auto-discovered by Cargo as a separate binary. Keeping its source
under this directory reuses the frozen console dependency budget without adding
routes to the console library/server. No dependency or manifest changes.

Bind: 127.0.0.1:8788 only. A separately administered local reverse proxy terminates
TLS at the configured `https://example.test` origin, port 443. Preserve that Host
and Origin. Do not trust Forwarded/X-Forwarded headers; this binary ignores them.
Only proxy this listener from that HTTPS virtual host. Keep the backend unreachable
from the LAN. The proxy must cap header bytes, connections, header/body read time,
and request bodies (8192 bytes). The app imposes its own limits too: at most 16
connections at once (more wait in the kernel's queue), 30 s idle, 30 s from a request's
first byte to its answer, 16 KiB read a request, 20 s for the client to take an answer
(`spud_console::listener`); 120 requests a minute for the page, script and `/pending`,
and a separate 20 a minute for `/assertion`; one `/assertion` at a time (a second gets
429 at once and never reaches the node); a 5 second handler deadline, 24 seconds for
`/assertion`, and an 8192 byte body cap.

What a hostile process on the same machine can still do: it can reach 127.0.0.1:8788
and copy the Host and Origin (they are plain strings), so it can use up either budget
or hold the connections and the single assertion place, and the owner then gets 429 or
waits during an incident. It can read `/pending`, which holds public data only (the
same file is world-readable). It cannot approve anything: the executor verifies the
signature, origin, challenge and pinned key, and this frontend holds no key. Behind
the proxy every visitor arrives from the same address, so the app cannot tell the
owner from such a process: availability is not guaranteed.

The proxy's certificate/key are root controlled; restrict its key to the proxy
identity. Reload on restart only. This frontend has no TLS key, API credential,
signing key, state-root mount, or outbound HTTP client. No ACME or generation code.
The exact origin in root-owned `/etc/spudguard/approval.toml` is the only setting:

```toml
origin = "https://example.test"
```

No install hook enables or starts these units. Create distinct `sg-approval` user
and group manually during a separately reviewed installation. Never add it to
sg-exec. A root administrator exports `sg-verify --passkey-request` from the exact
manifest on stdin to root-owned `/run/spudguard-approval/pending.json`, mode 0644,
in a root-owned 0755 directory. Export contains public data only; freshness is
checked at admission. Publish with an atomic replacement. No automatic producer
is implemented. Registration needs no pending file. Use the exact origin host as
RP ID when registering here; the registration page uses location.hostname.

The separate socket has root-created pathname /run/spudguard-passkey-submit.sock,
root:sg-approval 0660. systemd Accept=yes launches `sg-verify --lease relay` as
sg-exec with stdin/stdout on the socket. One EOF-delimited strict JSON admission
object, maximum 131072 bytes at the executor (frontend maximum 8192 assertion
bytes), one result line. The relay runs normal admission, passes the ticket to
the applier socket and replies with the applier's result or a stable refusal code.
Socket permissions authenticate local access; this is deliberately not
custody_ipc, whose protocol is ticket claiming only.
The socket never accepts paths, arbitrary commands, pin changes or availability
switches. Admission retains every existing check and recomputes the digest.

The frontend maps raw credential ID to the public alias in the pending export.
The executor independently selects the pinned key and verifies signature/origin/
challenge/RP/UP/UV/backup mode; the mapping is not authority. No assertion is saved
or logged by the frontend. No retry is automatic. A lost socket reply is uncertain.
The frontend never sees a ticket. It shows success only for the applier's exact
success lines, and shows nothing the node sent. Any other reply means refused or
unknown. Preserve nonce state on uncertainty.

Compromised page limit: it can lie about the manifest and ask the phone to sign a
different digest. WebAuthn binds the signed bytes but does not provide trusted
transaction display. A swapped signature cannot approve the original manifest;
a malicious page can still solicit approval of another action it displays falsely.
Independent node notification delivery remains essential and unqualified.
