# Product sign-in lines from the journal

Status: implemented in the sensor (`src/product_login.rs`, read in the journal helper).
Not deployed, and not measured on a real host. Off unless configured.

## What it does

A `native_journal` source can name selectors. A selector picks journal records by where
they come from. If a record's message matches one of the selector's patterns, the
record becomes a typed `product_login` record. The record carries these fields:

- product
- outcome (`success` or `failure`)
- account
- source address
- source host, for Home Assistant

The message text never leaves the helper process. Records that the selector picks but no
pattern matches are passed over, so the cursor moves on and nothing is sent.

## Settings

```toml
[[sources]]
id = "journal"
kind = "native_journal"
detect = true                 # verified sign-in records are alert-eligible

[[sources.product_logins]]
product = "proxmox_ve"        # default units: pvedaemon.service, pveproxy.service

[[sources.product_logins]]
product = "proxmox_backup"    # default units: proxmox-backup.service, proxmox-backup-proxy.service

[[sources.product_logins]]
product = "vaultwarden"
containers = ["vaultwarden"]  # Docker, journald log driver

[[sources.product_logins]]
product = "home_assistant"
units = ["home-assistant@homeassistant.service"]

# A product without built-in patterns needs patterns of its own:
[[sources.product_logins]]
product = "tailscale"
units = ["tailscaled.service"]
patterns = [
  { name = "ts_example", outcome = "success", regex = '^example wording (?P<account>\S+) from (?P<addr>\S+)$' },
]
```

### Choosing records

- **`units`** matches journald's `_SYSTEMD_UNIT`. Journald sets this field from the
  sender's control group, so the sender cannot choose it. Use an exact name, or a
  template prefix that ends in `@`. Records chosen this way are `verified`, with reason
  `unit_match`.
- **`containers`** matches `CONTAINER_NAME` on records whose unit is `docker.service`.
  Docker's journald log driver writes these records and names the container. Records
  chosen this way are `verified`, with reason `container_match`.
- **`identifiers`** matches `SYSLOG_IDENTIFIER`, which is the sender's own claim.
  Records chosen this way are `unverified_claim`, with reason `identifier_claim`. They
  are never alert-eligible.

If a selector gives none of the three, a built-in product uses its default units.

### Bounds

- At most 8 selectors.
- At most 8 units, 8 containers and 8 identifiers per selector.
- At most 8 patterns per selector, each at most 512 bytes. Each pattern is compiled with
  a 256 KiB limit and matched in linear time.
- A pattern's named groups can only be `account`, `addr` and `host`.
- Patterns you give replace the product's built-in ones.
- The pattern runs over at most 4096 bytes of the message.

A source that breaks a bound fails with `source_product_logins` or
`product_login_pattern`, and the other sources still run.

## Built-in patterns, and what is confirmed

"Confirmed" means the wording comes from the vendor's own document or source code. Every
record carries `pattern_confirmed`, so the manager can tell confirmed patterns from
unconfirmed ones.

| product | pattern | outcome | wording (message text as the journal holds it) | source | confirmed |
|---|---|---|---|---|---|
| `proxmox_ve` | `pve_auth_failure` | failure | `authentication failure; rhost=<addr> user=<account> msg=…` | Proxmox VE wiki, Fail2ban (`pvedaemon`, `journalmatch = _SYSTEMD_UNIT=pvedaemon.service`) | yes |
| `proxmox_ve` | `pve_auth_success` | success | `<user@realm> successful auth for user '<account>'` (no address) | forum posts only | no |
| `proxmox_backup` | `pbs_auth_failure` | failure | `authentication failure; rhost=[<addr>]:<port> user=<account> msg=…` | PBS wiki, Fail2ban (its `api/auth.log`) | wording yes; journal unit no |
| `proxmox_backup` | `pbs_auth_success` | success | `successful auth for user '<account>'` | forum posts only | no |
| `vaultwarden` | `vw_password_failure` | failure | `[…][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: <addr>. Username: <account>.` | Vaultwarden wiki, Fail2Ban Setup | yes |
| `vaultwarden` | `vw_totp_failure` | failure | `[…][ERROR] Invalid TOTP code! Server time: … UTC IP: <addr>` | Vaultwarden wiki, Fail2Ban Setup | yes |
| `vaultwarden` | `vw_admin_failure` | failure | `Invalid admin token. IP: <addr>` | Vaultwarden wiki filter (no sample line) | filter only |
| `home_assistant` | `ha_invalid_auth` | failure | `… [homeassistant.components.http.ban] Login attempt or request with invalid authentication from <host> (<addr>). Requested URL: …` | Home Assistant `components/http/ban.py`, fail2ban page | yes |
| `home_assistant` | `ha_invalid_auth_old` | failure | the same line without `<host> (…)` | secondary sources | no |

There is no built-in pattern for `tailscaled`. No stable wording for sign-ins or new
peers could be confirmed.

Things still to check on a real host before relying on these patterns:

- **PBS journal unit.** Which unit writes PBS's authentication line to the journal is not
  documented. Forum filters name both `proxmox-backup.service` and the
  `proxmox-backup-api` tag.
- **PVE success line.** Whether it starts with `<user@realm>`.
- **Home Assistant prefix.** What prefix Home Assistant's log line carries under systemd
  or Docker.
- **Address form.** Whether `rhost=` uses the `::ffff:` form, which is seen only in forum
  logs. The address parser accepts all of these forms anyway: plain, `::ffff:` mapped,
  `[addr]:port` and `addr:port`.

## Event shape

The event is a journal event (`source = "journal"`). It keeps the usual members (cursor,
boot, realtime, trusted fields, `selector`) and adds two more:

```json
{"kind":"product_login",
 "product_login":{"product":"proxmox_ve","outcome":"failure","pattern":"pve_auth_failure",
                  "pattern_confirmed":true,"account":"root@pam","source_addr":"192.0.2.10"},
 "selector":{"identity":"verified","reason":"unit_match","profile":"product_login"},
 "content_collected":false, "…":"…"}
```

How the fields are filled:

- **`account`** is `null` when the line has no account or the account holds control
  characters. It is bounded to 128 escaped bytes.
- **`source_addr`** is the canonical address. An IPv4-mapped address is given back as
  IPv4. When the line has an address that cannot be parsed (`rhost=unknown`), the value
  is `null` and `source_addr_unreadable` is `true`.
- **`source_host`** appears for Home Assistant only. It is bounded and limited to
  host-name characters.
- **The route** is `alert` only when the source sets `detect = true` and the identity is
  `verified`. Otherwise it is `retain_only`.

The `projection` step checks the fact a second time. Any member it does not know, or a
malformed value, drops the whole fact.

## Cost

When selectors are configured, journalctl is asked for `MESSAGE` on every record. It is
also asked for `CONTAINER_NAME` when a selector names containers. The selection, pattern
run and parsing all happen in the helper's reader thread. The existing per-call budgets
and the 50 records per second live token bucket still apply.

## The manager

`spud-ingest` reads `data.kind = "product_login"` and the `product_login` object as a typed fact
(`agent_alert::typed`), and `spudd` makes a finding of it: `sg-product-login-failure-v1` or
`sg-product-login-success-v1`. A manager older than that ignores these events.
