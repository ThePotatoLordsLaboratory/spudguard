# Fleet, certificates and the site file

`spudctl pki`, `spudctl site` and `spudctl fleet` turn the hand procedure for putting a sensor on a
machine (a build, private scripts, a typed device id, a hand-edited site file, openssl by hand)
into commands. One rule for the whole tool, as for `spudctl release`: a command that changes
something prints its plan (`"status":"plan"`, `"execution":"none"`, and `apply_with`, the flags
that would apply it) and changes nothing unless it is given `--apply`. A command that cannot be
undone also needs its target typed back with `--confirm <exact name>`: `fleet remove` (the
machine's name: its key is deleted there, so its device id is gone for good, and with `--revoke`
the gateway never enrols that id again) and `pki renew --authority` (the authority's name: every
gateway's and sensor's `ca_file` must then be replaced). `--plan` is still accepted and changes
nothing; `--plan` with `--apply` is refused. Every command refuses bad input before touching
anything; keeps a dated copy (`NAME.before-...`) of every file it replaces; and writes a receipt
(the hash chain of `RELEASES.md`). Output is one JSON document; a refusal is
`{"status":"refused","reason":CODE}` with exit code 2 (`confirm_required`, `confirm_mismatch`
for a missing or wrong `--confirm`).

Older builds acted unless given `--plan`. Scripts written for them must add
`--apply` (and `--confirm` for the two above); without it they now only print the plan.

Run them on the manager's own host (the gateway runs there too): the site file is edited
locally, and the gateway's commands are run there.

## Who holds the keys

These commands hold the keys to every machine. Give the certificate authority directory to one
dedicated operator account on the manager host: not root's interactive account, not the
manager's or the gateway's service account, and not any account a model or automation runs
as. The directory must be that account's, mode 0700; `ca.key` must be a single-link 0600 file
of that account. Every `pki` and `fleet` command refuses to run otherwise
(`pki_dir_readable_by_others`, `pki_key_readable_by_others`, `pki_dir_owner`). The key is read
only to sign, is never printed, never copied out of the directory and never sent to a machine.
Back `ca.key` up offline (encrypted); without it no certificate can be renewed, and every
sensor must then be given a new authority. The fleet list and the fleet state directory belong to
the same account (the state directory must be 0700).

## Certificates: `spudctl pki`

```text
spudctl pki init   --dir /var/lib/spudctl-pki --name lab --apply
spudctl pki issue  --dir /var/lib/spudctl-pki --name gateway --kind gateway --server-name gateway.example.test --request /root/gateway.csr --apply
spudctl pki issue  --dir /var/lib/spudctl-pki --name host1 --kind device --request /root/host1.csr --apply
spudctl pki renew  --dir /var/lib/spudctl-pki --name host1 --apply
spudctl pki renew  --dir /var/lib/spudctl-pki --authority --apply --confirm lab
spudctl pki status --dir /var/lib/spudctl-pki [--out /var/lib/spudctl-pki/status.json]
```

- **How they are made.** Ed25519 throughout. `init` makes the key and a self-signed authority
  certificate (basic constraints CA, path length 0, key usage certificate and CRL signing).
  `issue` reads a PKCS#10 request, checks its signature (the requester holds the key), and signs
  a certificate for that key: `gateway` gets server use and its `server_name` as the only DNS
  name; `device` gets client use and the subject `spudguard-device` (a device is named by its
  key). Signing is done by `rcgen` (already in the workspace, ring backed); the request and the
  result are read by a small DER reader (`src/der.rs`). Before anything is written, every
  certificate is checked three ways: its signature against the authority key, its fields, and
  the product's own TLS verifiers (`spud_wire::tls::PinnedServerVerifier` for the gateway,
  `PinnedClientVerifier` for a device), the ones the sensor and the gateway run. The tests also
  check that `openssl verify -purpose sslserver|sslclient` accepts them and that a request made
  by openssl is read correctly.
- **Validity** (constants in `src/pki.rs`): authority `CA_VALIDITY_DAYS` = 3650, gateway and
  device `LEAF_VALIDITY_DAYS` = 365, every certificate backdated `BACKDATE_SECONDS` = 3600.
- **Status.** `status` lists the authority and every issued certificate with its expiry, and
  marks each `ok`, `renew_due` (fewer than `RENEW_BEFORE_DAYS` = 30 days left) or `expired`.
  The document has `schema` `spudguard.pki-status.v1`, `generated_at`, `renew_due`, `expired`
  and `last_error` (`null`, `certificate_renewal_due` or `certificate_expired`), the shape the
  manager's health checker reads. `--out` writes it atomically as a private file.
- **Renewal keeps the key**, so the device id (sha256 of the public key) and the gateway pin do
  not change. A new serial and validity are signed and checked as at issue; the old file is
  kept beside it. What must be reloaded is printed: for the gateway, install the certificate as
  its `certificate_file` and restart `spudguard-gateway.service` (it reads its certificate only
  when it starts; sensors need nothing); for a device, install it as the sensor's
  `certificate_file` and restart `spud-agent.service` there (the gateway admits by device id,
  which is unchanged; `fleet renew` does both). `renew --authority` re-signs the authority with
  the same name and key, checks that every issued certificate still chains to it, and says to
  copy `ca.pem` to the gateway's and every sensor's `ca_file` and restart them.
- **Refusals.** `init` never overwrites an authority (`pki_authority_exists`). `issue` under a
  name already used by another key is refused (`pki_name_in_use_by_another_key`); the same key
  gets its certificate back (`reused`).
- **Undo.** Issued files are under `issued/`; a replaced one is kept as
  `issued/.NAME.pem.before-STAMP`. `fleet remove` retires a machine's certificate
  (`.NAME.pem.retired-STAMP`), because its key is deleted with the sensor.

## The site file: `spudctl site`

```text
spudctl site device add    --site /etc/spudguard-shadow/site.toml --device DEVICE_ID --agent-id 002 --name host1.example.test --receipts /var/lib/spudctl-fleet/site-receipts [--apply]
spudctl site device remove --site /etc/spudguard-shadow/site.toml --device DEVICE_ID --receipts DIR [--apply]
spudctl site device list   --site /etc/spudguard-shadow/site.toml
spudctl site binding add    --site FILE --kind session|admin_ssh|admin_sudo|audit_host|service_sudo --from /root/binding.toml --receipts DIR [--apply]
spudctl site binding remove --site FILE --kind session --index 1 --sha256 DIGEST --receipts DIR [--apply]
spudctl site binding list   --site FILE
```

- **What changes.** One block of lines is inserted (after the last block of its kind) or taken
  out; every other byte, comments and keys this build does not know included, stays as it was.
  `device add` writes `[feeds.agents.devices."<id>"]` with `agent_id` and `name`. `binding add`
  writes one `[[routine.<kind>]]` element from a small TOML file holding that binding's keys (and,
  for `admin_sudo`, its `runas` and `stopgap` tables).
- **Scheduled sudo jobs: `service_sudo`.** For a job where a timer, with no terminal and no SSH
  login, makes one service account run one fixed command through sudo as another service
  account. Each run writes three lines from `sudo` (the command line, then the session opening
  and closing); the three together are routine only for an exact binding:

  ```toml
  [[routine.service_sudo]]
  agent_id = "030"
  host = "host.example.test"
  account = "svc-sync"      # who runs sudo
  runas = "svc-data"        # USER=
  command = "/usr/bin/python3 -I -B /usr/local/lib/example/sync.py"   # the text after COMMAND=
  cwd = "/var/lib/svc-sync" # the text after PWD=
  ```

  The command line must carry no `TTY=` (a person at a terminal typing the same command is not
  the job) and nothing beyond these members; the two session lines count only for a sudo
  process whose command line was just seen (within an hour, at most 32 runs remembered in all,
  the same table as the other session bindings), once each, for exactly these two accounts. A
  restart between the lines loses nothing. Every member is compared as whole text, with no
  wildcards, prefixes or patterns, because a binding that matches more than the one job would
  also hide an attacker who runs something similar. Refused: an empty member, a control
  character or newline, `account` equal to `runas`, a space at either end or a ` ; ` inside
  `command` or `cwd`, a repeated binding, more than 64 bindings for one machine (256 in all).
  The matching function names the binding (`service_sudo:<id>`); the manager's per-kind count
  shows these as `session` until it reads that name.
- **Checks before writing.** The file is parsed as TOML before and after: the difference must be
  exactly the intended block (`site_edit_changed_more_than_the_block`). The candidate is then
  validated by the manager's own parser, `spudd::site::SiteConfig::from_toml_str`, called as a
  library; a refusal is reported with the manager's `field: reason` and nothing is written.
  Refused: a device already named, a sensor id already used by another device, a `[[host]]` entry
  giving the same sensor id another name, a missing or repeated `[feeds.agents]`, a duplicate
  binding, a device block edited by hand (it holds more than the two keys: take it out by hand),
  a binding whose digest is not the one `list` printed. The file must be a regular, single-link
  file with no group or other access (the manager's own rule).
- **Writing.** A dated copy `site.toml.before-<label>-STAMP` with the same owner, group and mode;
  then a temporary file in the same directory with that owner, group and mode, synced and renamed
  over the site file; then read back. If the file changed after it was read, nothing is written
  (`site_changed_meanwhile`).
- **Takes effect** when the manager next starts: restart its unit. (`fleet add` and `fleet remove`
  restart it and check its health.)
- **Undo.** `device remove` / `binding remove`, or put the dated copy back.

## The fleet list

One file, owned by the operator account, not writable by group or others. Unknown keys are
refused; every value is checked before it is used. A made-up example:

```toml
schema = "spudguard.fleet.v1"

[fleet]
state_dir = "/var/lib/spudctl-fleet"               # 0700: receipts, ids, policy labels, requests
pki_dir = "/var/lib/spudctl-pki"                   # the authority (above)
agent_program = "/opt/spudguard/build/spud-agent"  # the program pushed to machines
agent_unit = "/opt/spudguard/build/spud-agent.service"  # the shipped unit, installed unchanged
# settle_seconds = 60          # wait at the verification step before sampling resources
# delivery_wait_seconds = 180  # wait for delivery after a start, a renewal or an upgrade

[gateway]
host = "main"                          # the [[machine]] that runs the gateway (must be reach = "local")
connect = "192.0.2.10:8443"            # what sensors connect to
server_name = "gateway.example.test"   # the name in the gateway certificate
# config = "/etc/spudguard/gateway.toml"
# program = "/usr/local/libexec/spudguard/spudd"
# unit = "spudguard-gateway.service"
# enrol_dir = "/root/spudguard-enroll"
# allow_dropin = "/etc/systemd/system/spudguard-gateway.service.d/10-address.conf"
# health = "/var/lib/spudguard-gateway/health.json"
# firewall = { kind = "nftables", family = "inet", table = "filter", chain = "input" }  # or { kind = "iptables", chain = "INPUT" }

[manager]
site = "/etc/spudguard-shadow/site.toml"
health = "/var/lib/spudguard-shadow/shadow-manager-1/health.json"
# unit = "spudguard-shadow.service"
# state = "/var/lib/spudguard-shadow/shadow-manager-1"   # for announcing changes (below)
# account = "spudguard-shadow"
# program = "/usr/local/libexec/spudguard/spudd"
# announce = "print"           # or "run" (this tool runs `spudd announce-change` itself)

[[machine]]
name = "main"
reach = "local"                        # this machine
address = "192.0.2.10"                 # the address the gateway sees from it
role = "main"                          # main: 40 MiB / 48 MiB / 50 % unless `limits` says otherwise
asset = "main"
site_id = "001"
site_name = "main.example.test"
journal = { message_text = ["sshd", "sudo", "su", "cron", "logind"], detect = true }

[[machine]]
name = "host1"
reach = "command"
command = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "root@host1.example.test", "/bin/sh", "-s"]
address = "192.0.2.11"
role = "endpoint"                      # the shipped unit's 32 MB / half-core budget
asset = "host1"
site_id = "002"
site_name = "host1.example.test"
journal = { message_text = ["sshd", "sudo"], detect = true }
files = { detect = true, extra = [{ path = "/srv/app/conf", kind = "tree", max_depth = 2 }] }
tails = [{ id = "app", path = "/var/log/app/alerts.json", expected_uid = 1001, line_text = true }]
# audit = { kind = "audit_exec", path = "/var/log/audit/audit.log", detect = true, live_dry_run = "2026-11-10: audit_live 30 min, verdict clean" }
groups = ["app-logs"]                  # further groups the unit needs for those sources
# limits = { memory_high = 25000000, memory_max = 32000000, cpu_quota_percent = 50 }
# chunk_bytes = 262144                 # the guest transport may limit the size of each piece
```

- **Reaching a machine.** `local` runs each step with `/bin/sh -s` here. `command` runs the
  listed program with its fixed arguments, without a shell, and writes the step to its standard
  input; the far side must run `/bin/sh -s` as root on it. Supply what fits: `ssh` with a key
  that is allowed only that (a forced command), or a hypervisor's guest-exec wrapper that passes
  standard input through. The environment is cleared except `PATH`, `LANG`, `HOME`, `USER`,
  `LOGNAME` and `SSH_AUTH_SOCK`.
- **What travels.** The command line is the same constant for every step: nothing from the
  fleet list or a step is ever added to it. Every step is one of the fixed scripts in
  `src/fleet_remote.rs`, sent on standard input. Only a block of variables in front of it differs;
  each value is checked (printable, no line break, bounded; a number; or base64 for file content)
  and written as a quoted here-document, which the shell never expands. In the scripts every value
  is used in double quotes, and only numbers appear in shell arithmetic (a test reads every script
  to check this, and another runs them with hostile values through a recording command and finds
  the same command line every time and nothing run). The program goes in pieces of `chunk_bytes`
  (default 256 KiB), each with its offset and its own SHA-256 checked there before it is appended,
  so the far side holds one piece at a time. Replies are `SPUDCTL key=value` lines, at most 64, at
  most 4 MiB, keys and values checked, no repeats; other lines (a login banner) are ignored.
- **Did anything run.** The first thing a step prints, once it runs as root (or, in a rehearsal,
  as the current user), is `SPUDCTL started=<step>`. A reply without it is reported as *nothing
  was sent or run*, with the cause: `cannot_connect` (the command could not start, or ssh's own
  exit 255), `cannot_become_root`, `timed_out`, or `transport_failed` (another exit before the
  step began). Every result says `far_side` (`nothing was sent or run: ...`, `ran`, or `ran;
  failed at step X`) and `anything_ran`; a failure names its step, code and `ran` (`no`, `yes`,
  `unknown`, or `local` for a failure on this machine).
- **The tool's own folder on the machine.** `/var/lib/spudctl-remote` (root, 0711) holds what is
  staged (program pieces, new files, `check/` with the candidate configuration, 0750 to the
  sensor's group so the sensor's check can read it); `kept/` (0700) holds the old copy of every file
  the tool replaces, named after its path (`_etc_spudguard_agent.toml.before-STAMP`). Nothing is
  staged or kept inside a folder the sensor's file watch covers (`/etc/spudguard`,
  `/etc/systemd/system`, and so neither beside the program): a new file is renamed into place
  when the tool's folder is on the same filesystem, and otherwise written in place (the reply
  lists it under `written_in_place`). Each result lists the copies it kept (`kept`).
  `remove --purge` deletes the folder (not on the gateway's machine).
- **Sources.** `journal` (native journal, the profiles whose message text is sent, `detect`),
  `files` (`fim_extended` with up to 8 extra folders; a folder already in the sensor's fixed table
  is refused, because the sensor then refuses to start), `tails` (up to 8). The sensor's groups
  follow from them (`systemd-journal` for a journal source, plus `groups`).
- **Enrolment sources.** Every device is enrolled for every kind the gateway knows (`audit`,
  `canary`, `fim`, `gap`, `health`, `journal`, `policy`, `quarantine`, `tail`), whatever it collects
  now: a device's sources cannot be widened after enrolment.
- **The audit log is switched on in order of proof.** The journal, the file watch and tails need
  nothing more. An `audit` source (the live system audit log) is added to the sensor's
  configuration only when its entry carries `live_dry_run`, a dated note (`YYYY-MM-DD: what was run
  and what it showed`) of a live dry run on that machine, or when the sensor there already reads an
  audit source. Until then it is held: the probe says so, and the plan prints the dry-run command
  (`audit_live 30 /var/log/audit/audit.log`, from `spud-agent`'s examples, as an account that can
  read the log). Once included, the probe stops the run if the
  sensor's account could not read the log (owner, group and mode of the log and its folder against
  the unit's groups: give the log a read group, auditd's `log_group`, and name it in `groups`),
  and warns when the audit daemon does not run.
- **Policy label.** Derived once per machine from its name and sources, kept in the state
  directory, and used ever after, so changing a machine's sources later never changes the label it
  was enrolled with.

## `spudctl fleet`

```text
spudctl fleet plan    --list /etc/spudctl/fleet.toml [--machine host1]
spudctl fleet add     --list /etc/spudctl/fleet.toml --machine host1 [--announced] [--apply-firewall] [--apply]
spudctl fleet enrol   --list /etc/spudctl/fleet.toml --machine host1 [--apply]
spudctl fleet status  --list /etc/spudctl/fleet.toml [--machine host1]
spudctl fleet upgrade --list /etc/spudctl/fleet.toml --machine host1 [--announced] [--apply]
spudctl fleet renew   --list /etc/spudctl/fleet.toml --machine host1 [--apply]
spudctl fleet remove  --list /etc/spudctl/fleet.toml --machine host1 [--revoke] [--purge] [--apply --confirm host1]
spudctl fleet accept-address --list /etc/spudctl/fleet.toml --machine host1 --address 192.0.2.12 [--apply]
```

**add-sheet** prints a sheet with the steps for one new sensor: the fleet-list entry and the
`fleet add` command for the manager, the commands for the sensor (check the release file, install
it, check the gateway pin, start it), and how to see that it arrived. It only writes text: it reads
no file, reaches no machine and changes nothing. Every value is refused unless it is plainly a
name, a number or a digest, so nothing on the sheet can be more than that to a shell. There is no
secret on it: what it calls the enrolment token is the public `device` id that `fleet add` prints.
`--gateway-cert-sha256` is the gateway's pin, `key_sha256` of `gateway` in `pki status`. With
`--json` the sheet is one JSON document (`spudguard.sensor-enrollment-sheet.v1`).

```text
spudctl fleet add-sheet --arch x86_64 --hostname host1 --gateway-host 192.0.2.10 --gateway-port 8443 --gateway-cert-sha256 PIN --version 1.0.0 [--tarball-sha256 SHA256] [--json]
```

**plan** prints, for every machine, every step `add` and `upgrade` would take (each with what it
does), the sources and whether each is held, the configuration it would write, the drop-ins, the
site-file change, the gateway address line, the firewall rule, the announcement commands, the
enrolment sources, the tool's folder and the files `remove` would delete. It contacts no machine
and changes nothing.

**add** runs these steps for one machine; each is safe to repeat (what is right is left as it
is), and the first failure stops the run with what was done, what failed (with the far side's
own code) and what remains:

| Step | What it does | Root |
|---|---|---|
| probe | read-only on the machine, nothing written there: operating system and version, kernel, processor against the program's, glibc against the highest `GLIBC_2.N` the program asks for, free disk (three times the program) and memory (twice the sensor's ceiling), its clock against this one (stop beyond 300 s), the tools the steps use, the address it reaches the gateway from (asked of the kernel with `ip route get`, or a connected UDP socket; nothing is sent), the sensor there (installed build, running build, its configuration), the audit daemon and the audit log's owner, group and mode. The address is recorded here (`machines/NAME/address.txt` in the state directory) on the first probe; it must be the list's `address`, and a later probe that finds another one stops the run: `fleet accept-address` accepts the move on purpose | |
| preflight | read-only at the gateway: its configuration accepted by `gateway-devices`, and the running gateway is the installed program (otherwise restart it first: it runs one file with the manager); on the gateway's machine a baseline of everything under the shared configuration directory | |
| gateway | the gateway's address drop-in gains `IPAddressAllow=<address>` (old copy kept in the tool's folder), reload, the effective list checked, gateway restarted, fresh health, and every device the gateway heard from in the five minutes before must be heard again after the restart; otherwise the old drop-in goes back and the gateway is restarted on it | yes |
| firewall | with `[gateway] firewall`: the one rule for this address and the gateway's port (`nft add rule inet filter input ip saddr A tcp dport P accept`, or `iptables -I INPUT -s A -p tcp --dport P -j ACCEPT`) is printed; it is added only with `--apply-firewall`, and the chain is listed before and after: exactly that one line more and every other line unchanged, or the rule is taken out again (by its handle) and the run stops. Never a range, never another rule. A rule already there is left alone. Without `firewall`: the gateway's host is checked for loaded rules, and if it has some the run says to name the chain | yes |
| announce | when a sensor is already there and the program or configuration is about to be replaced: the manager is told which files, with the hash of the new content (`spudd announce-change`, see below) | |
| program | pushed in pieces to the tool's folder (offset and SHA-256 of each piece checked there), the whole SHA-256 checked, `--help` must run there, installed root 0755 (old one kept in the tool's folder) | |
| account | system account `spudguard-agent`, no home, no login | yes |
| dirs | `/etc/spudguard` and `pki` root 0755 (on the gateway's machine: checked, never changed), `/var/lib/spudguard-agent` 0700 | |
| key | Ed25519 key made on the machine (`spudguard-agent` 0600, never overwritten, never sent); a certificate request comes back | |
| certificate | signed here (`pki issue`), installed root 0644 with the sensor's own copy of the authority (`agent-ca.pem`, so the gateway's `ca.pem` is never touched); chain and key checked there | |
| config | `agent.toml` checked first by the sensor's own parser here; then staged in the tool's folder and checked there by the sensor itself (`--supervise --check` as its account). Only if the sensor accepts it does it replace the one in place (root 0644, old one kept); a refusal stops the run with the sensor's own code (`agent_code`, and each refused source), the old configuration untouched, nothing restarted. Then `enroll-request` as its account | |
| site | the device named in the site file (as `site device add`); with root the manager is restarted and must show two fresh health records with every input following and exactly the devices the file names, or the previous file is put back and the manager restarted again | restart |
| enrol | the gateway's `gateway-enroll` line and the sensor's line, side by side; all six fields (device, asset, epoch, generation, policy, fingerprint) must be equal, and equal to what the fleet list and the authority say this machine is; only then `--confirm` with that id, which must print `applied=yes`. Nothing is typed. An active device is left as it is; a revoked one is refused | |
| unit | the shipped unit unchanged, the drop-ins; the effective user, groups, `MemoryMax`, CPU quota and drop-in list must be as intended before anything starts | yes |
| start | `systemctl start` (not enabled at boot); when the sensor already runs, it is restarted only when it needs it (see `upgrade`) and otherwise left alone; on the gateway's machine the baseline is compared again and the sensor is stopped if anything under the shared directory changed | yes |
| verify | after `settle_seconds`: active, no restarts, memory under the ceiling, no listener, owners and modes, the unit file is the shipped one, the journal helper inside the unit; delivery seen at the gateway | yes |

*Undo:* `fleet remove --machine M --revoke --apply --confirm M`.

**enrol** runs the enrolment step alone, from the request `add` saved.

**status** shows per machine what an operator needs after a change: `installed_build` (SHA-256 of
the program file) and `running_build` (of the running process's program) and whether they are the
same, `started_at` (the process start, taken to this machine's clock), `delivered_since_start`
(the gateway heard from it since then), `last_contact` and `last_contact_age_seconds`,
`failing_sources` by code (`id=code`, as the manager's health record last named them; `unknown`
when that record cannot be read here or has no record from the sensor yet), `certificate_days_left`
and `certificate_renew_due`; also reachable, running, restarts, memory, enrolled, delivering
(heard from within 300 s), waiting records and whether it is the fleet's program; and for the
gateway whether it runs the installed program. Read-only.

**upgrade** brings one machine's sensor to the fleet's program and configuration. Steps (each with
its own plan line):

1. **probe**, as for `add` (the address check included).
2. **gateway_check**: the device is enrolled and active.
3. **check**, when the program or the configuration changes: the program is pushed in pieces to
   the tool's folder (hash and `--help` checked there), the new configuration is staged in
   `check/`, and the program that will run it checks it (`--supervise --check` as the sensor's
   account). A refusal stops here with the sensor's code; nothing is replaced or restarted.
4. **announce** the files about to be replaced, with their new hashes (below).
5. **replace**: the program and configuration that change are put in place; the old ones are kept
   in the tool's folder and the result names them.
6. **restart**, only when needed: the sensor does not run, its running program is not the
   installed one, or a settings file (`agent.toml`, the certificate, the authority copy, the key,
   the unit or a drop-in) is newer than the process. The process start is known to the second, so
   a file written up to two seconds before it also counts (one restart more, never one less). A
   current sensor is left alone, and the result says which it was (`agent`: `left_alone: current`
   or `restarted (<reasons>)`; status `current`, `restarted`, `upgraded`).
7. **delivery**: the gateway must hear from the device within `delivery_wait_seconds`, or the kept
   program and configuration go back by themselves, the sensor restarts, and the result is
   `rolled_back` with whether delivery resumed. Times are this machine's, so a far side's clock
   cannot cause a false rollback.

Restart and delivery need root; a rehearsal does everything before them and reports the restart as
`planned_needs_root` with its reasons (status `rehearsed`).

**Announcing a change.** The sensor's file watch reports every change to a watched file. Before
`upgrade` (or `add` over a sensor already there) replaces the program or the configuration, the
manager is told which files on that machine change and the hash of their new content.
For example, a planned configuration update can be announced with this command.

```text
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd announce-change --state STATE --asset 002 --path /etc/spudguard/agent.toml --sha256 HEX --valid-seconds 900 --reason "spudctl fleet upgrade host1"
```

With `[manager] state` and `announce = "run"` the tool runs these itself on the manager's host,
one after another, before replacing anything. With `announce = "print"` (the default, for when the
tool does not run on the manager's host) the run stops before replacing anything, with the exact
commands in `announce_commands`; run them, then repeat the command with `--announced` within 900
seconds. Without `[manager] state` nothing is announced and the plan says so. The sensor does not
hash files under `/etc/spudguard` (its own settings folder), so a configuration change there ends
as `no_content_hash` at the manager even when announced.

**accept-address** records a machine's new address after a move on purpose: change `address` in
the fleet list first; `fleet accept-address --list L --machine M --address A --apply` accepts only the
list's address. The gateway's address list still holds the old one; `fleet add` adds the new one.

**renew** renews the machine's certificate with the same key (`pki renew`), installs and checks it
there, and with root restarts the sensor and requires delivery again.

**remove** stops and disables the sensor and deletes exactly its own files (the unit and its
drop-ins, `agent.toml`, `agent-ca.pem`, `device.pem`, `device.key`, the program and `.part`); takes the
device out of the site file (manager restarted and checked, with root); with `--revoke` revokes it
at the gateway (a revoked id is never enrolled again); retires its certificate. Kept: dated copies,
and without `--purge` the state directory and the account. `--purge` also removes those and moves the
machine's local state aside. It never removes the shared directories of the gateway's machine. It does
not shrink the gateway's address list; take the address out of the drop-in by hand if wanted.

## Rehearsal and tests

`rehearsal_root` in `[fleet]` (tests only) puts every sensor path under that directory, runs nothing
as root and nothing as another account, and reports the root steps as `planned_needs_root`. The
running sensor's process id is read from `run/spud-agent.pid` under it (with root it is asked of
systemd).

- `tests/fleet_rehearsal.rs` uses it on loopback as the current user, the sensor machine reached
  through a command (a wrapper that records its own command line, then runs `/bin/sh -s`): `pki
  init` and `issue`, a real `spudd gateway`, `fleet plan` (nothing written, nothing reached), `fleet
  add` (probe, program in pieces, key, certificate, configuration checked by the sensor, request,
  site edit, enrolment by comparison; nothing but the sensor's files in its settings folder), `fleet
  add` again (everything `unchanged`), a recorded address that differs (the run stops at the probe)
  and `fleet accept-address`, the sensor started by the test as the unit would, `fleet status`
  (installed and running build, delivered since start), `fleet upgrade` with nothing new (left
  alone), with a new build (pieces, the sensor's check, announced with the real `spudd
  announce-change` into a manager state directory, old copy kept in the tool's folder, restart
  planned for `program_changed`; after the test restarts the sensor, status shows the new build
  running and delivering), with an audit source and no dry-run note (held) and with one (added,
  restart planned for `settings_changed:agent.toml`), `fleet renew` and delivery with the renewed
  certificate, every step's command line the same, `fleet remove --revoke --purge`. Only planned
  there: the gateway's address drop-in and restart, the firewall rule, the account, the unit and
  drop-ins, the start and restarts under systemd, the resource check and the manager restart. It
  needs `spudd` and `spud-agent` built into the same target directory; without them it says so and
  passes, unless `SPUDCTL_E2E_REQUIRED=1`.
- `src/fleet_remote_tests.rs` runs the real step scripts with `/bin/sh` in a temporary directory:
  the quoting of every variable in every script, hostile values through a recording command (one
  command line, nothing run), a run that never started and why, the configuration gate with a
  refusing sensor (old configuration untouched, the sensor's code back), program pieces checked by
  hash and offset, the restart decision against a real running process, and the probe writing
  nothing.
- `src/fleet_tests.rs` answers the steps from a script, for what needs root to see: an upgrade that
  keeps or rolls back, a refused configuration (nothing replaced or restarted), a current sensor left
  alone, announcements before any replacement (`print` and `run`), every stop of the probe (clock,
  processor, glibc, disk, memory, tools, route, address), an address move and its acceptance, the
  audit gate, the old address list put back when enrolled devices are not accepted again, the
  firewall rule printed, added exactly, or taken out again, status, and a run that never reached
  the machine.

## Not covered

Enabling the sensor at boot; shrinking the gateway's address list or removing the firewall rule on
remove; a machine behind address translation (the probe requires the route address to be the list's
`address`); announcing the certificate, the authority copy, the unit and the drop-ins (only the program
and the configuration are announced); upgrading the manager and gateway program (that is `spudctl release` and the manager's own
rehearsed upgrade; `fleet status` shows when the gateway runs a replaced file); a manager or gateway
on another host than the one running `spudctl`; reloading devices and bindings without a manager
restart (needs a reload hook in the manager).
