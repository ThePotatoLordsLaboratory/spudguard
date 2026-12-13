# Connect FXBot as a Line 3 advisor

[Documentation index](INDEX.md) · [Optional configuration](public/CONFIGURATION.md) · [AI review](AI-LAYERS-ARCHITECTURE-COMPARISON.md)

SpudGuard 1.0.0 can name **FXBot** as the external agent on its third review line. FXBot reads and
advises. It cannot act. The same steps work for **OpenClaw** and for any **HTTPS webhook**.

> **What 1.0.0 does today**
>
> - It stores your Line 3 choice on the manager after an admin unlock: the connector, the address,
>   the signing method, the secret's SHA-256 and an hourly cap.
> - **Test connection** sends one signed connectivity request. That request carries no case data.
> - It does **not** forward cases to FXBot automatically. A case packet, described
>   [below](#for-fxbot-and-plugin-authors-the-contract), leaves only when a signed-in operator presses
>   **Ask Line 3 (Auto-decide)** for that one case (`allow_line3_auto_decide` in `console.toml`),
>   with the external agent in force. FXBot's reply is shown as **Line 3 decided & why** and is
>   recorded as advice, never acted on. Nothing is sent on a timer or for every new case.
> - That packet carries the case's full network picture: connected addresses with their offline IP
>   location, AS and scope, ports and services, direction, bytes and packets, connection state and the
>   owning process. Only secrets (passwords, tokens, keys, bearer strings, URL credentials) are
>   masked. Treat FXBot as a party that sees your network.

## What the connector does and does not do

| | In 1.0.0 |
|---|---|
| Connectors | `fxbot` (FXBot), `openclaw` (OpenClaw) and `webhook` (any HTTPS webhook). All three use the same Line 3 path, checks and limits. |
| Authority | Every stored request states `"execution_authority":"none"`. The manager does not read a request without that exact value. |
| Replies | A reply must state `"execution_authority": "none"`, or SpudGuard refuses it. Accepted advice goes to the owner and never counts as the second model vote that an action needs. |
| Not allowed | Containment, firewall or network changes, closing or silencing cases, approvals, signing, scheduling and running commands. |
| Traffic | An HTTPS POST only. Redirects are not followed. Nothing goes out until you turn on both settings below. |

## Before you start

- A manager and console set up as in [Getting started](public/GETTING-STARTED.md), with
  [admin unlock](public/CONFIGURATION.md) working.
- An FXBot endpoint that you control and that the console's machine can reach. The address must
  start with `https://` and use a DNS name or an IPv4 address, with an optional port and path. It
  can have no user name, password, query or fragment and may be up to 200 characters long. SpudGuard refuses `0.0.0.0`,
  link-local addresses (`169.254.0.0/16`, where cloud metadata services answer), multicast and
  broadcast addresses.
- A secret of 16 to 512 printable characters with no spaces, for example from
  `openssl rand -hex 32`. Configure the same value in FXBot.

## Step 1: Turn on the two settings

The manager and the console each have their own switch. Both must be on, and both must name
the same key folder.

In the manager's site file (`/etc/spudguard-shadow/site.toml`), add to your existing
`[console_changes]` section:

```toml
[console_changes]
# ... your existing inbox settings ...
allow_line3_agent = true
model_keys_dir = "/var/lib/spudguard-shadow/model-keys"
```

In the console's file (`/etc/spudguard-shadow/console.toml`):

```toml
allow_line3_agent_probe = true
model_keys_dir = "/var/lib/spudguard-shadow/model-keys"
```

Create the folder, owner-only, for the service account:

```sh
install -d -o spudguard-shadow -g spudguard-shadow -m 0700 /var/lib/spudguard-shadow/model-keys
```

- Use an absolute path outside the manager's `--state` folder. If the two files name different
  folders, the console refuses with `console_model_keys_mismatch`.
- Start both processes with the same `--site` file, then restart the manager and the console.
- Without `allow_line3_agent`, the manager refuses the change with `line3_agent_off`.
- The **Test connection** button appears only when both switches are on: the console's
  `allow_line3_agent_probe` and the site's `[console_changes] allow_line3_agent`. If either is
  off, `spudd` does not install the connection-test bridge, so the console hides the button. You
  see no refusal on the page. `allow_model_changes` does not affect this button. If a test ever
  reaches the manager's check with the site switch off, it is refused with `line3_agent_off`.
  Treat that code as a backend diagnostic.
- The shipped console unit permits loopback traffic only. Add a narrow drop-in for the FXBot
  address as shown in [Console bridges and egress](public/CONFIGURATION.md#console-bridges-and-egress).
  Do not remove the network restriction globally.

The example files [`rust/site.example.toml`](../rust/site.example.toml) and
[`rust/console.example.toml`](../rust/console.example.toml) show these keys in context.

## Step 2: Fill in the Line 3 form

Open **AI & Models** (`/models`), unlock admin settings and find **What line 3 asks**. Under
**An external agent or webhook**:

| Field | What to enter |
|---|---|
| Connector | **FXBot** (`fxbot`) |
| Signed with | **A bearer token**, sent as `Authorization: Bearer <secret>`, or **An HMAC of the request**, sent as `x-spudguard-timestamp` (Unix seconds) and `x-spudguard-signature-256: sha256=<hex>`. The HMAC-SHA256 covers the timestamp, a full stop and the request body. With HMAC, the secret itself never leaves. |
| Address | Your endpoint, for example `https://fxbot.example.test/spudguard/line3` |
| Secret | Write-only. It is stored as `line3-<sha256>.key`, mode `0600`, in `model_keys_dir`, and never shown again. Requests name only its SHA-256. If you leave it empty, SpudGuard keeps using the secret already stored for the same address. |
| Most an hour | 1 to 600 calls (the form suggests 6). Start low. |

The **Secret** field appears only when both settings allow a key folder. Without a secret, the
console does not ask for the external agent, because the manager could not sign calls to it.

## Step 3: Test, then ask

1. Press **Test connection** (called "Try it" in `console.example.toml`). The console sends one
   request with this exact body, signed the way you chose:

   ```json
   {"schema":"spudguard.escalation.probe.v1","kind":"connectivity_test","read_only":true,"execution_authority":"none"}
   ```

   It waits for up to 8 seconds and reads at most 4 KiB of the reply, which it never shows. A
   secret typed for the test is written to a one-use owner-only folder and removed afterwards.
   Nothing is saved, and the test does not count against the hourly cap. You can run one test at a
   time, at most one every five seconds and at most ten a minute.
2. Read the result. The page shows one of two answers. Troubleshoot them differently.

   **Answered with an HTTP error status.** Any HTTP reply counts as reachable. The page says
   **It answered.** and shows the **HTTP status** and the time taken, never the reply itself.
   Only status **200** means the link works. Any other status is an error:

   | HTTP status | Likely cause |
   |---|---|
   | `401` or `403` | The bearer token or HMAC secret does not match the one configured in FXBot |
   | `404` | Wrong endpoint path in **Address** |
   | `3xx` | A redirect. SpudGuard does not follow redirects, so use the final address |
   | `429` | FXBot is limiting requests. Wait, then test again |
   | `5xx` | FXBot or a proxy in front of it failed. Check FXBot's own logs |

   Behind the page, the manager's check names these replies with a code too:
   `external_agent_refused_auth` for 401 or 403, `external_agent_redirect_refused` for a redirect,
   `external_agent_busy` for 429 and `external_agent_http_error` for any other status. The page
   shows the HTTP status instead.

   **It did not answer.** No HTTP reply arrived: either the console refused before sending, for
   example with no secret to sign with, or the endpoint was unreachable. The page shows an error
   code instead of a status:

   | Code | Meaning |
   |---|---|
   | `external_agent_unreachable` | No connection: connection refused, DNS failure, TLS or certificate error, or no reply within the request's limit. Also check the host and route, and the console unit's network restriction: it permits loopback only until you add the egress drop-in |
   | `external_agent_timeout` | The test as a whole ran out of time |
   | `line3_secret_missing` | No secret was typed and none is kept for this address |

   The form refuses an address it does not accept, such as `0.0.0.0`, a link-local, multicast or
   broadcast address, before any test is sent.

3. Press **Ask this external agent**. The secret file is written first, then the request goes to
   the manager's change inbox. The manager checks everything again: its switch, the address, the
   cap, and that `line3-<sha256>.key` exists, is owner-only and holds exactly the bytes its name
   promises. It records the change beside every other console change. The card then reads
   "In force: FXBot for advice only, at most *N* an hour".

To go back, press **Ask the second model** on the same card. The site's own Line 3 model is used
again.

## OpenClaw, webhooks and assistants

- **OpenClaw** (`openclaw`) and **HTTPS webhook** (`webhook`) are the same path with another label.
  The setup, signing, limits and authority are identical.
- An **MCP server** for read-only case and health lookups by an assistant that you run is a
  proposed companion tool. It is not part of 1.0.0. See [Upcoming updates](UPCOMING-UPDATES.md).
- The separate **FXBot plugin** submitted upstream is also listed there. It is not part of 1.0.0,
  and this connector does not need it.

## For FXBot and plugin authors: the contract

This is the contract the 1.0.0 library checks. As noted above, a case packet is sent only when an
operator presses **Ask Line 3 (Auto-decide)** for one case; **Test connection** sends only the
connectivity request.

**Request** (`spudguard.escalation.v1`, JSON, HTTPS POST): `schema`, `case_id`, `severity`,
`scenario_code`, `evidence_digest` (SHA-256), `line1_summary` and `line2_proposal_summary` (at most
2,400 characters each), `escalation_reason` (at most 200), `created_at_utc`, `read_only_advisory: true`
and `execution_authority: "none"`. The summaries carry the event, what the manager's review was
shown, the sensor's own evidence, nearby network records, the playbook's facts and the Line 1 and
Line 2 readings. Their network part names connected addresses with offline IP location, AS and
scope, ports with their usual service, direction, bytes and packets, state and the owning process.
Secrets (private keys, passwords, tokens, bearer strings, URL credentials) are replaced by
`[redacted-secret]`, and a packet that still seems to contain one, such as a private key header, a
bearer string or an SSH key, does not leave. Addresses, MACs, host names, user names and paths are
**not** removed from this packet: they are removed only when a case is exported or shared. Treat
FXBot as a party that sees case data and your network.

**Reply** (JSON, at most 16 KiB, HTTP 200):

```json
{
  "execution_authority": "none",
  "advisory_summary": "Plain advice for the owner, up to 1000 characters.",
  "confidence": "medium",
  "suggested_checks": ["Up to eight checks of up to 200 characters each"],
  "agrees_with_line2": true
}
```

`confidence` is `low`, `medium` or `high`. `suggested_checks` and `agrees_with_line2` are optional.
SpudGuard refuses an unknown member, a missing or different `execution_authority`, deeper nesting or
an oversized reply. `agrees_with_line2` is advice and never a vote. In the library, a call times out
after 20 seconds by default (at most 60), and the hourly cap is 10 by default (at most 600).

## Security checklist

- [ ] **HTTPS only**, with a certificate that the console machine's system trust store accepts.
      The connection test uses the system roots and no custom CA file.
- [ ] The endpoint is on a **private network** or behind its own authentication. FXBot rejects any
      request without a valid token or HMAC. We recommend that it also rejects an
      `x-spudguard-timestamp` more than five minutes old.
- [ ] `model_keys_dir` is `0700` and each `line3-<sha256>.key` is `0600`, both owned by the service
      account. SpudGuard refuses a secret file with any other mode.
- [ ] The secret is never put in `site.toml`, `console.toml`, shell history, issues, screenshots
      or logs. After rotating it, delete the old `line3-<sha256>.key` once the new one is in force.
- [ ] The **hourly cap** is as low as works for you.
- [ ] `execution_authority = "none"` everywhere. Never give FXBot SpudGuard approver keys, SSH
      keys, the admin authenticator or any route to the executor.
- [ ] The console's egress drop-in allows **only** the FXBot address.
- [ ] You have checked what FXBot itself logs and keeps, and who can read it.

Report a security problem with this connector privately, as described in the
[security policy](public/SECURITY.md).
