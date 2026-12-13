# Network host quarantine

**Shipped in 1.0.0, off by default.** Network host quarantine is part of the release, but a fresh
install quarantines nothing. The console's **Actions & Quarantine** page appears only when you set
`allow_quarantine_actions = true` in the console's file, and even then the site starts in **Trial**
mode with an **empty per-host allowlist**: no machine can be acted on until you name it. Every change
on the page needs a live Admin Mode unlock. The [status table](#what-ships-in-100) separates what
ships and is tested from what depends on your own router, firewall or hypervisor.

Quarantine cuts one host off from the network while the manager stays reachable. It never touches
the machines that keep your network running, and every quarantine ends, by an owner's release or by
the end of its lease.

## What ships in 1.0.0

| Part | Status |
|---|---|
| Trial, Learning and Live operating modes | **Shipped.** `Trial` is the default and never acts. `Learning` records dry-run "would act" decisions only. `Live` may act on allowlisted hosts |
| Emergency stop | **Shipped.** One button, **Stop actions and request release**, stops every playbook and asks every network host to release what it holds |
| Per-host allowlist (`spudguard.action-allowlist.v1`) | **Shipped, empty by default.** Up to 256 hosts, each named one by one with its network host and the actions allowed there |
| Protected infrastructure denylist | **Shipped.** Built from your site file and checked before and after the allowlist; it always wins |
| Network hosts (`spudguard.network-hosts.v1`) | **Shipped.** Eight providers, up to 32 hosts, each with **Test connection** |
| Four built-in action playbooks (`spudguard.action-playbooks.v1`) | **Shipped.** Listed [below](#built-in-action-playbooks) |
| Line 3 bounded investigation and exact-undo repair | **Shipped, needs a site repair door.** Without `quarantine-site.json` naming one, Line 3 cannot touch a quarantined machine |
| Blast-radius circuit breaker | **Shipped.** At most 3 quarantines an hour by default, 10 at most |
| Your router, firewall or hypervisor | **Site-specific.** SpudGuard's drivers are tested against the providers' documented interfaces, not against your device. Prove each one in `Learning` before `Live` |
| `spud-execd` Proxmox bridge containment and Stage A3/A4 hardware drills | **Not qualified.** This older, separate containment path is still held. See [System state](SYSTEM-STATE.md) |

## Before you turn it on

1. Set `allow_quarantine_actions = true` in the console's file and restart the console. The console
   also needs `operator_store`.
2. List your critical machines in your site file (`[actions]` `gateways`, `name_servers`,
   `owner_addresses`, `time_sources`) so they are protected.
3. Add one network host, press **Test connection**, and add one machine you can afford to lose to
   the allowlist.
4. Stay in **Learning** for a while. Read every "would act" row against what really happened.
5. Practise a release by hand on each network host you use, then move to **Live**.

For Line 3's confined tools, also write the optional owner-only `quarantine-site.json` in the
manager's state directory: it names the repair doors, extra protected names and addresses, the
manager's address and Line 3's own model. Without it, quarantine still works and Line 3 has no way
into a quarantined machine.

## Three operating modes

Nothing moves to the next mode on its own. Going back to an earlier mode is always allowed and takes
effect at once.

| Mode | What happens | What it is for |
|---|---|---|
| **Trial** (default) | Sensors, cases and routines run as usual. No playbook acts or simulates | Watch the system on your real traffic first |
| **Learning** | Playbooks are evaluated and each decision is recorded as a dry-run lease with its audit row. No machine and no network is changed | Find false positives and missing protected entries before anything acts |
| **Live** | A playbook that passes every check quarantines an allowlisted host through its network host, and its lease ends by owner release or its own end | Contain a real incident |

Every decision is checked in a fixed order, and each check can only narrow it: your own "safe"
ruling, the playbook being disabled, `Trial`, the emergency stop, the strength of the evidence,
protected infrastructure, the allowlist, a network host that keeps the manager reachable, the
actions that host's entry allows, the circuit breaker, then `Learning` (simulate) or `Live` (act).

## Per-host opt-in allowlist

Even in Live mode, only hosts that you have named one by one can be quarantined. **The allowlist is
empty by default**, so a fresh install can quarantine nothing. Add a host only after you have checked
that cutting it off is safe, that it has a sensor that still reports, and that you know how to reach
it if a release fails. There are no wildcards and no whole-subnet entries.

## Protected infrastructure

Some machines are never acted on, whatever the allowlist, the mode or a model says: SpudGuard's own
names (`spudguard`, `spudguard-manager`, `spudguard-gateway`, `localhost`), the collector and the
manager, every address in your site file's `gateways`, `name_servers`, `owner_addresses`,
`time_sources` and notification route, the manager's own address, loopback, the endpoint of every
configured network host, the manager's guest ID, and anything you add in `quarantine-site.json`. The
list is checked before and after the allowlist, and a request that names a protected target is
refused.

If SpudGuard cannot tell where the manager is, no live quarantine is opened at all: a quarantine
that could cut the manager off is never risked.

## Emergency stop

The **Emergency stop** at the top of Actions & Quarantine is the one authoritative kill switch. One
press of **Stop actions and request release** stops every action playbook at once (a running Line 3
session sees it before its next tool call) and asks every network host to release what it holds.
While the stop is on, the page says **Actions stopped** with the number of releases not yet
confirmed, and offers **Retry release** while any remain. **Turn the emergency stop off** is refused
while any lease may still hold a host, so you cannot resume with a quarantine whose release is
unconfirmed.

## Universal network host isolation

Each network host isolates one machine in the place that already controls its traffic. A quarantine
or a release counts only when the network host **affirmatively confirms** that exact change for that
exact target. An empty `200 OK`, an unreadable answer or a bare exit status of 0 confirms nothing:
an unconfirmed quarantine stays `pending_reconciliation`, an unconfirmed release stays
`pending_release` and is tried again.

| Provider | How a host is isolated | Ends by itself at lease end | Manager escape hatch set by SpudGuard |
|---|---|---|---|
| **UniFi** | The client is blocked through the controller (`block-sta` / `unblock-sta`) | No | No, rely on your own rules |
| **Proxmox VE** | Guest firewall options and tagged rules through the API (`PVEAPIToken`), or a forced-command SSH helper | No | Yes, over the API |
| **OPNsense** | The host's address is added to a quarantine alias used by a block rule | No | No, rely on your own rules |
| **pfSense** | The host's address is appended to a quarantine alias used by a block rule | No | No, rely on your own rules |
| **MikroTik RouterOS** | An address-list entry carrying the lease as its router-side timeout | Yes, over HTTPS | No, rely on your own rules |
| **OpenWrt** | ubus over HTTPS, with a session login when needed | No | No, rely on your own rules |
| **Linux `nftables`** | One atomic `nft -f` script with a timed set element and the manager's accept rules, run locally, over a forced-command SSH key or a signed webhook | Yes, when local or over SSH | Yes, when local or over SSH |
| **Signed generic HMAC webhook** | An HMAC-SHA256 signed JSON request to your own handler for any other firewall, switch, hypervisor or cloud. The handler must confirm what it applied | No | No, rely on your handler |

A Proxmox VE guest's original firewall state is read, checked and journaled **before** anything is
changed, and its release restores and verifies that state first; without that journal the
quarantine refuses to start. Secrets are never in configuration: a host names the SHA-256 of its key
file, and the owner-only file must hash to exactly that digest before it is used. Nothing runs
through a shell.

Leases last 30 minutes by default, from 1 to 60 minutes. Where the provider cannot end the
quarantine itself, the manager releases it at lease end; until the network host confirms the
release, the lease stays held and is shown as such.

Examples in this project use reserved addresses only, such as `192.0.2.10` for a quarantined host and
`198.51.100.5` for the manager. Flow export from the same routers is described in
[Router integrations](routers/ROUTER-INTEGRATIONS.md).

## Built-in action playbooks

| Playbook | Steps | Line 3 |
|---|---|---|
| `quarantine_and_line3_inspect` | Quarantine, Black Box capture, Line 3 inspection, owner or lease release | Read-only views |
| `persistence_quarantine_and_repair` | Quarantine, Black Box capture, Line 3 inspection and bounded repair, owner or lease release | Read-only views and reversible repairs |
| `lateral_movement_quarantine` | Quarantine, Black Box capture, block the remote attacker's address, Line 3 inspection, owner or lease release | Read-only views |
| `forensic_capture_only` | Black Box capture and Line 3 inspection. No quarantine | Read-only views |

Each playbook states the severity, the number of corroborated signals and whether a model or a
high-confidence sensor must confirm the attack. You can turn each one on or off.

## Line 3 bounded investigation and exact-undo repair

Inside a quarantine, Line 3 (your own model, or an external advisor such as FXBot behind a signed
webhook) only **proposes** the next step. The runner holds every limit:

- **A closed list of verbs:** seven read-only views and four reversible repairs. A repair runs only
  when the playbook allows repairs and names that verb, and only through the repair door your
  `quarantine-site.json` names. Never a raw shell.
- **Checked targets:** no shell characters, no `..`, no protected path, unit or address.
- **Undo first:** every repair writes an exact-undo snapshot (path, mode, owner, size, SHA-256 and
  the bytes) before it acts, and **Undo Line 3 Change** restores it atomically and reads it back.
- **No loops:** a bounded number of steps, the same call never twice, and the session ends at the
  step timeout, the session deadline, the lease's end or the emergency stop.
- **Advice only:** a release is recommended only after a read-only check of what was changed. The
  recommendation releases nothing; you do.

A release alone does not prove that credentials, services or a baseline are safe: check them before
you trust the host again. See [Hard stops and recovery](SCENARIO-ACTION-PLAYBOOKS.md#hard-stops-and-recovery).

## Share what you learn

A quarantine outcome from your network, sanitized, helps improve the playbooks for everyone. Use the
**Action playbook / quarantine outcome** type in the
[Share a Sanitized Case](../.github/ISSUE_TEMPLATE/community-case-share.yml) form, or see
[Share sanitized cases](COMMUNITY-CASES.md).
