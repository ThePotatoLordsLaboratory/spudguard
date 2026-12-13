# spud-labgate

`lab-gate [ROOT_OWNED_CONFIG]` holds SSH custody; `lab-ssh SOCKET` sends one JSON
request from stdin and prints one JSON reply. There is no direct SSH fallback.
No provisioning, enrollment, service installation or migration is performed.

Example approval (read the code privately into stdin; never put it on argv):

```json
{"op":"approve","code":"123456","hosts":["example.test"],"profiles":["defense-console"]}
```

Omitting `seconds` selects 1800; maximum 3600. A code is consumed once.
The verifier ports SHA1/six digits/30 seconds/±1 step from spud-execd/totp.rs,
without changing the executor. Five wrong codes within 600 seconds lock approval,
including after restart; the fifth wrong code answers `totp_locked` (the same wire
code as spud-execd) and is audited once as `totp_lockout`. Backward clocks fail closed. The secret is exactly 20
raw bytes, not base32 text; provision through a reviewed owner-only ceremony.
Consumption history never prunes; 4096 uses require reviewed maintenance rather
than silent replay reset. Corruption and a second writer fail closed. So does a
state file that is gone while its audit is still there (`state_missing`): put it
back, or review the loss and move the audit aside before a fresh start. If a
crash cut the last line of the audit or outbox, that line stays as it is and the
next event starts a line of its own.

```json
{"op":"run","host":"example.test","profile":"defense-console","command":["/usr/local/libexec/example-console-ticket"]}
```

The command must exactly equal that profile's configured vector. Windows bind
to the kernel peer UID, named hosts and profiles. Profiles carry both host and
operation scope. Three example profiles provide distinct console ticket,
research/inventory and provider routes. They are not OpenSSH config files;
callers must be migrated explicitly. No stdin streaming, PTY, caller SSH options,
forwarding or arbitrary shell is supported. Even fixed arguments beginning with
a dash are rejected; privileged flags belong inside reviewed remote helpers.
OpenSSH internally joins command arguments: the broker quotes each literal
argument before passing the argv to SSH, preserving shell syntax as data.

SSH ignores user and system configuration, authentication helpers, multiplexing, proxies and default keys.
The key and known_hosts paths must be ones ssh reads as written: no spaces,
quotes, backslashes, `%` or `$` (`config_path`). Pins come only
from configured known_hosts, indexed by the allowlisted alias. Key and secret
must be broker-owned 0600/0400 single-link files in owner-only directories.
The daemon config and every ancestor must be root-owned and non-writable by
group/other; the daemon refuses to authorize its own UID or root. Socket parent
must be owned by root/broker without group/other writes. Socket mode 0666 allows
connection attempts; SO_PEERCRED admits only listed UIDs before reading input.
Frames, connection count, request timeouts and captured output are bounded.
A stale socket requires operator review/removal.

State, audit and phone-outbox appends are fsynced before admission. Events have
sequence, UID, window ID, scope, expiry and a canonical config digest. Notifier
failure poisons admission. FileNotifier durably queues JSON lines but does not
send phone messages; connect a reviewed delivery/retry adapter before cutover.
Audit/outbox never contain codes, secret/key bytes or command output. Rotation
and queue acknowledgements are operator work; never truncate replay state or
confuse queue acceptance with delivery.

Active sessions use wall and monotonic deadlines. An independent /usr/bin/timeout
supervises the fixed /usr/bin/ssh invocation even if the daemon dies. Local
process groups are killed on completion/error/expiry. SSH closure cannot undo
completed remote changes or terminate deliberately detached remote work; remote
helpers need their own execution bounds. Restart discards every window.

Profile vectors are checked when the config loads: the first word (or the word
after one leading `/usr/bin/sudo` or `/usr/bin/doas`) must be an absolute helper
path in literal canonical form strictly under one of `allowed_helper_prefixes`
(an allow-list; default `["/usr/local/libexec/"]`, at most 16). Each prefix must
be absolute, canonical, end in `/`, be at least two levels deep, lie outside the
folders below, and not equal, contain or sit under a system program or library
folder (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib*`, `/usr/libexec`,
`/usr/local/bin`, `/usr/local/sbin`, `/usr/local/lib`, `/lib*`, `/etc`,
`/usr/share`, `/opt`), so stock tools such as `systemctl`, `usermod`, `cat`,
`bwrap` or the dynamic loader can never be a profile. The deny lists stay as
defence in depth: the helper must also lie outside `/tmp`, `/var/tmp`, `/dev`, `/proc`,
`/run/user`, `/run/lock`, `/run/shm` (also by their `/var` names), `/home` and `/root`, and must not be a shell, an interpreter
(`python*`, `perl*`, `ruby*`, `node*`, ...), a generic wrapper (`env`, `xargs`,
`timeout`, `nsenter`, ...), a container or guest executor (`docker`, `qm`, `pct`,
...), `ssh`/`sftp-server` or a file tool. No argument may name the session input
(`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`). `sudo -n` is impossible (no
argument may start with a dash), so a `sudo` profile needs an exact NOPASSWD
rule for that helper on the far side.

Refused requests of an allowed peer (`run_refused`, `approve_refused`) are
recorded with the peer UID and the refusal code only, at most 32 per 600 s; the
next record carries `suppressed_refusals`. Peers that are not allowed are
refused before any byte is read and go to the journal with their UID, not to the
durable audit or the outbox. The broker refuses to start with a real or
effective UID of root (`broker_is_root`), and requires
the folders holding the key and the secret to be its own and owner-only.

Tests generate disposable client/host keys and use an unprivileged loopback
sshd in nested user/mount/network namespaces. No lab identity is loaded.
Namespace-local mounts and loopback setup do not alter the host.
`two_uid_custody_namespace` maps three subordinate UIDs (newuidmap, the
caller's /etc/subuid range) in an unprivileged user/mount/net namespace with a
private tmpfs. The broker runs as one account. Two allowed client accounts and
the never-allowed namespace root talk to it over the real socket. It proves
that a client account cannot read, list, replace or link the key, secret, state,
audit or outbox, cannot use another peer's window or replay its code, and that
root is refused before input; the broker refuses to open as namespace root
(`broker_is_root`), and also refuses a key owned by a client account or
group-readable. Inside the cargo sandbox only the caller is mapped,
so that run prints `two_uid_custody_gate: UNQUALIFIED`; the gate is qualified
only by running the test binary on a host that maps the range (it prints
`QUALIFIED`).
