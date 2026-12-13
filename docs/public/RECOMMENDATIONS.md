# Recommended hardware, network setup and add-ons

What to run SpudGuard on, how to arrange your network around it, and which extras are worth having.
For the setup itself, see [Getting started](GETTING-STARTED.md).

**The short version:** one spare mini-PC with 2 cores, 2 GB of memory and an SSD; your router's flow
export; a free authenticator app; and a backup copy on another machine. Everything else can wait.

The sizes here are starting points, not test results. Your traffic and how long you keep evidence
matter more than the number of machines, so measure yours in the first week.

## Hardware

### The manager machine

It runs the gateway, manager, console and flow collector, and should be on all the time.

| Your network | Processor | Memory | Disk | For example |
|---|---|---|---|---|
| **Small:** 1 to 10 machines | 2 cores | 2 GB | 32 GB SSD | Mini-PC, Raspberry Pi 5, small virtual machine |
| **Medium or busy:** 10 to 40 machines, with flow records and daily summaries | 4 cores | 4 to 8 GB | 64 GB SSD or more | Mini-PC, medium virtual machine |

- **Use an SSD.** Every batch from a sensor is committed safely to disk before it is acknowledged.
  Memory cards are slow at this and wear out; on a Raspberry Pi, use a USB or NVMe SSD.
- **Leave room for evidence.** Sealed sensor records may grow to 8 GiB by default, and two weeks of
  snapshots sit beside them.
- **Check the operating system.** The release programs need 64-bit Linux, systemd and **glibc 2.39
  or newer** (Ubuntu 24.04 and Debian 13 qualify). Otherwise
  [build from source](GETTING-STARTED.md#step-1-get-spudguard).
- **Keep it boring.** A dedicated machine is best. Avoid sharing it with anything that faces the
  internet, and remember that a manager running as a guest goes dark with its host.
- **Keep its clock right.** Readiness checks refuse to trust a clock that is not synchronized.

### The sensors

Each watched machine runs one sensor, on x86_64 or ARM64 Linux.

| | Budget, helpers included |
|---|---|
| Memory | Design target **32 MB** (32,000,000 bytes) combined RSS. Up to a **40 MB** (40,000,000-byte) working ceiling only for a measured Black Box recording or read-out need |
| Processor | At most **half of one core** on average |
| Black Box | 1 to 10,240 MiB per sensor; 5,120 MiB in the planning defaults |

The supplied unit limits CPU and cgroup memory. Cgroup charges include page cache.
[Measure](GETTING-STARTED.md#check-its-resource-use) the sensor and helpers on each machine.
Record the measured cause of any excess during recording or readout. Do not raise limits automatically.
The planned budget of each sensor appears on **Machines** beside its own reported memory and processor use.
Change budgets with `spudctl resources` (a preview until you add `--apply`) and apply service limits
by hand, one machine at a time. See [Hardware and sizing](../runbooks/HARDWARE-AND-SIZING.md).

### Recorder and recovery

Budget disk separately for the [optional black box](CONFIGURATION.md#inspect-a-black-box).
Review fill, state, last report time and missed writes before requesting a random sample.
The default keeps old segments when full. Automatic quiet-day inspection is opt-in and off by default.
Save both manager and gateway state and [rehearse restoring the pair](GETTING-STARTED.md#upgrading-and-going-back).

## Optional: a local AI model

**You do not need one.** With no graphics card and no model, you still get detection, alerts, cases,
flow summaries, the console and backups. A model adds a plain-language explanation to a case.

| Video memory | What to run | What you get |
|---|---|---|
| **0 GB** | No model | Everything except explanations. Start here. |
| **4 to 8 GB** | One small quantized model, 3B to 8B | Short explanations and a fast first look (line 1) |
| **16 GB** | A small 3B to 8B model for line 1, and one of about 14B for line 2 | A quick first look, then a more careful second opinion |
| **24 GB or more** | A small model for line 1, and 14B to 32B for line 2 | The same, with a stronger reviewer. A 32B model nearly fills 24 GB alone, so run it *with* a second model only if you have more. |

- **Test a compatible OpenAI-style chat server**, such as llama.cpp, vLLM or Ollama.
- **Put it on a separate machine** if you can, so a busy model never slows the manager.
- **For a local profile use a literal loopback or private address**, for example
  `http://127.0.0.1:8080/v1`. Keep external access disabled for this profile.
- **Protect the link, because it carries case evidence.** Use plain `http://` only on loopback unless you explicitly accept a private-network exception. For a model on another machine, choose one:

  | Link | In the profile | Good to know |
  |---|---|---|
  | **SSH tunnel** that ends on the manager (simplest) | `http://127.0.0.1:PORT/v1` | Encrypted by SSH |
  | **HTTPS** to its private address | `https://...` and `ca_file` | `ca_file` is the certificate to trust. The system's own list is not used. |
  | **Plain HTTP** to its private address | `plain_http_on_private_network = true` | **Not encrypted.** Only for a management network you trust, and refused together with `key_file`. |

- **Bigger is not always better here.** The job is a short, strictly formatted verdict with correct
  citations. A small model that follows the format beats a large one that does not.

### Recommended models by line (Hugging Face & APIs)

Our published decision models and custom quantizations are hosted on
[**PotatoLordsLaboratory (Hugging Face)**](https://huggingface.co/PotatoLordsLaboratory).

| Line | Role | Recommended picks | Notes |
|---|---|---|---|
| **Line 1** | Fast screening | [**`PotatoLordsLaboratory/kev-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/kev-4b-spudguard) *(recommended)* or [**`PotatoLordsLaboratory/vega-u-4b-spudguard`**](https://huggingface.co/PotatoLordsLaboratory/vega-u-4b-spudguard) *(compact ~15 MB adapter)* | Both live in the [**SpudGuard Line 1 Decision Models**](https://huggingface.co/collections/PotatoLordsLaboratory/spudguard-line-1-decision-models-6b18a9a6518797c49233d71c) collection. Apache-2.0, 100% synthetic-trained (`84.9%` / `82.2%` qual73 disposition accuracy, `89.0%` / `86.3%` rule assessment). `kev-4b-spudguard` serves via `kev` (`POST /v1/systemone`); `vega-u-4b-spudguard` uses zero-pickle `vegaml` heads over frozen `Qwen/Qwen3.5-4B`. |
| **Line 2** | Case investigation | [**PrismML ternary 27B GGUF**](https://huggingface.co/prism-ml) (~6–8 GB GGUF) or our custom 12.8 GB Inkling/Zero-Cool quant [**`PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB`**](https://huggingface.co/PotatoLordsLaboratory/Zero-Cool-Mini-LookAtMyQuant-12.8GB) | PrismML's 2.5-generation ternary 27B GGUF fits comfortably alongside Line 1 on a 16 GB GPU. Our `Zero-Cool-Mini-LookAtMyQuant-12.8GB` splice fits on a single 16 GB GPU; upstream `Blackfrost-Research/Zero-Cool-Mini` is an `in-testing` preview checkpoint (read its model card disclosures before use). Any strong OpenAI-compatible 14B–32B model on `llama.cpp`, `vLLM` or `Ollama` also works. |
| **Line 3** | Deep second opinion / review | **DeepSeek**-class or higher reasoning model | Run locally if you have the hardware, or connect a configured cloud provider or optional external advisor (FXBot, OpenClaw or HTTPS webhook). Review outbound data and cost before sending case summaries off-site. |
| **Line 4** *(planned, post-v1.0.0)* | Large cyber specialist escalation | Specialist cybersecurity model via the [**Blackfrost AI**](https://blackfrostai.com) API ([`Blackfrost-AI`](https://huggingface.co/Blackfrost-AI)) | **Not in 1.0.0.** Planned as an optional top escalation tier for high-stakes security cases; exact model, privacy boundary and API contract are not finalized yet. |

Always start a new model in **advice** mode (`[review] mode = "advice"`) and run `spudd qualify-model` on your own inference server before promoting it.

### Before connecting a provider

Start with local review and a small budget. The 38-entry catalogue includes multiple authentication
methods. Check the specific account, provider terms, outbound data and cost before enabling a cloud model
or Line 3 external agent. Device flow is the currently connected console path. Keep keys separate from
site settings. [Admin unlock and bridge configuration](CONFIGURATION.md) list the permissions.

### Advice first, qualification when you need it

This section is advice. The exact steps are in
[Getting started](GETTING-STARTED.md#4-local-ai-reviewer), which sets up one investigator.

A model can be fluent, confident and wrong, and an attacker can write log lines meant to mislead it.
So start where its answers cannot matter:

- **Advice** (`[review] mode = "advice"`) is for a profile that has **not** been qualified. Its
  explanation appears beside the case and decides nothing. This is the right first step for almost
  everyone.
- **Qualified** (`[review] mode = "qualified"`) is for a profile that has passed
  `spudd qualify-model`: a fixed set of cases with known answers, where failing one must-pass case
  fails the model. The manager then reads its receipt. A profile with a receipt is refused in
  advice mode, so the two modes never mix.

Stay with advice until you have a reason to qualify, and requalify after any inference change.

At every stage the AI can only write text. It cannot approve, execute or delete anything, and if it
fails or is switched off, your alerts still arrive. See
[AI layers compared](../AI-LAYERS-ARCHITECTURE-COMPARISON.md).

## Network

### Export flow records from your router

This is the most useful addition after your first sensor. It shows devices that cannot run one:
televisions, cameras, plugs. SpudGuard reads **IPFIX** and **NetFlow v9**. It does not read NetFlow
v5 or sFlow.

| Router | Where to look |
|---|---|
| OPNsense | Reporting, NetFlow. Choose version 9. |
| pfSense | The built-in flow export on recent versions, or the `softflowd` package |
| MikroTik | IP, Traffic Flow. Choose version 9 or IPFIX. |
| UniFi gateways | The NetFlow (IPFIX) setting, on models that have it |

Menus move between versions, so check your router's manual. Then:

- **Send it only to the manager**, on UDP port 2055, over your management network. Flow export is
  not encrypted and not authenticated.
- **Allow only your router.** The collector rejects every exporter you did not list.
- **Turn sampling off** if your router can keep up. A sampled export misses short connections.

#### How much detail to keep: `max_keys_per_slot`

For daily summaries, the collector keeps one entry for each conversation in every five minutes, up
to this limit. Past it, further traffic is *folded* into one total: still counted, but without the
detail of who talked to whom.

| Active devices | Start with |
|---|---|
| Up to about 25 | `256` |
| 25 to 60, or any that make many short connections | `512` |
| More | `1024`, and measure memory |

The **Network** page shows how much was folded. If it is often above 10%, double the number. The
most it accepts is `4096`, which is also the default if you leave it out. See the
[flow collector guide](../../rust/crates/spud-flow/FLOWD-INSTALL.md).

### Divide the network into zones

VLANs limit what one bad device can reach, and they make alerts far easier to read. SpudGuard does
not create them. You tell it which is which:

| Zone | What goes there | Label in `[flow]` | What the label means |
|---|---|---|---|
| **Management** | Router, switches, hypervisor and SpudGuard consoles | `sensitive_new_device` | A new device here is worth telling you about |
| **Servers** | Storage, virtual machines, self-hosted apps | `sensitive_new_device`, `server` | The same, and mail or relay traffic is expected |
| **Trusted LAN** | Your computers and phones | none | Ordinary |
| **IoT / untrusted** | Cameras, televisions, plugs | `untrusted` | Reaching inward is suspicious |
| **Guest** | Visitors | `untrusted` | The same |
| **VPN** | Your devices when away | `vpn` | Known remote access |

In `site.toml`, using example addresses. The first match wins:

```toml
[flow]
gateway_subnets = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]
admins = ["192.0.2.10"]             # the computers you administer from

[[flow.network]]
name = "Management"
cidr = "192.0.2.192/26"
sensitive_new_device = true

[[flow.network]]
name = "Servers"
cidr = "198.51.100.0/25"
sensitive_new_device = true
server = true

[[flow.network]]
name = "Trusted LAN"
cidr = "192.0.2.0/25"

[[flow.network]]
name = "IoT"
cidr = "203.0.113.0/25"
untrusted = true

[[flow.network]]
name = "Guest"
cidr = "203.0.113.128/26"
untrusted = true

[[flow.network]]
name = "VPN"
cidr = "198.51.100.128/25"
vpn = true
```

Labels never block anything, so they are a safe first thing to set. A useful starting rule for the
firewall itself: IoT and Guest may reach the internet but nothing inside, and only Management and
your own computers may reach the manager.

Traffic between two devices in the **same** zone never crosses the router, so flow records cannot
show it. `gateway_subnets` lets SpudGuard say "not covered" there, rather than imply all is well.

### Protect what your home depends on

Mark these machines `protected = true`. Their cases are never closed without a person, and they are
never candidates for containment:

- hypervisors
- storage and NAS
- backup servers
- firewalls and routers
- name servers and sign-in servers
- your password manager

```toml
[feeds.agents.devices."<device id>"]
agent_id = "021"
name = "nas.example.test"
protected = true
```

Enrolling a sensor does **not** set this, so add it yourself each time. A home whose storage or name
server is cut off by mistake cannot easily fix itself.

## Phone notifications

SpudGuard's notifier speaks the **ntfy** protocol.

| Channel | Works today? | Notes |
|---|---|---|
| **ntfy on your own server** | Yes. Recommended. | Private, with an access token. Reachable over your VPN. |
| **Public ntfy.sh** | Yes | No server to run. Anyone who learns the topic name can read it, so make it long and random. SpudGuard then refuses to name machines in the daily brief. |
| **Gotify or Pushover** | Not built in | You would need a bridge of your own that accepts ntfy messages. |

Keep it useful:

- **Set the daily brief's hour** with `daily_digest_hour` in `watch.json`, from 0 to 23, **in UTC**.
- **Set [quiet hours](CONFIGURATION.md#quiet-hours)** in UTC. Routine messages wait until the window ends.
  Critical, urgent system and test messages bypass it. Phone Do Not Disturb settings remain independent.
- **Test before you rely on it.** [Send the test message](GETTING-STARTED.md#3-phone-notifications),
  with your phone locked and off your home Wi-Fi. *Sent* means the service accepted the message, not
  that your phone showed it.
- **Test again** after changing phones or battery settings, which is when it quietly breaks.

## Approvals and security keys

Keep containment off. Admin unlock and containment approval use separate credentials and checks. The full comparison is in
[Approval methods](APPROVAL-METHODS.md).

### To begin: a free authenticator app

| Phone | App |
|---|---|
| Android | Aegis |
| iPhone or iPad | 2FAS or Ente Auth |

All can work offline. Make an encrypted backup of the app, and print SpudGuard's recovery list and
store it away from your computers. Recovery codes can release an action or replace a lost method.
They can never start one.

### For high assurance: two FIDO2 keys

Stage A3 requires a physical FIDO2 approval drill. Stage A4 requires isolated containment and rollback drills. Both remain unqualified. If you choose the two-key method, protect each key and test recovery separately.

In the two-key method they are **not spares for each other**:

| Key | What it does | Where to keep it |
|---|---|---|
| **Primary** | Approves actions | With you |
| **Second** | Approves changes to the rules | Offline, somewhere safe |

If you would rather have one key for both, choose the one-key method. In either, the printed
recovery list is your way back from a lost key.

Phone **passkeys are not available yet**. The [passkey guide](PASSKEY-SETUP.md) is a preview.

**Containment needs a Proxmox VE node**, a disposable test guest and an isolated test network to
prove it on. Without those, use SpudGuard for detection and carry out actions by hand. That is a
perfectly good way to run it.

## Backups

Follow **3-2-1**: three copies, on two kinds of storage, one of them somewhere else.

| Copy | How | When |
|---|---|---|
| On the manager | `spudguard-shadow-backup.timer` | Daily. The newest 14 are kept. |
| On another machine | That machine **pulls** it, and verifies it (below) | Daily |
| Offline or off-site | An encrypted disk or remote copy | Weekly or monthly |

- **Pull, do not push.** If the manager can write to the copy, so can whoever breaks into the
  manager.
- **SpudGuard ships no pull job.** Make one, for example a timer called `spud-backup-pull` that runs
  `rsync` over SSH with a read-only key, then `spudd verify-backup --full`. A working example is in
  [Getting started](GETTING-STARTED.md#5-backups).
- **Rehearse a restore** every month or so. A backup you have never restored is a hope.
- **Back up the secrets too**, encrypted and offline: your `site.toml` and above all the sensor
  certificate authority's `ca.key`. Without that key no certificate can be renewed, and every sensor
  must be enrolled again.
- **Mind how far it reaches.** The daily snapshot covers the manager. It does not include the
  gateway's own store, or your configuration.

## Worthwhile extras

| Add-on | When it helps | Guide |
|---|---|---|
| Router, storage and DNS events | Your gateway or NAS can send them | [Feeds](../../rust/crates/spud-feeds/FEEDSD-INSTALL.md) |
| Network sensor | You want connection details on one important machine | [Network sensor](../../rust/crates/spud-netsensor/SENSORD-INSTALL.md) |
| Canary files and decoy ports | You want a tripwire nobody should ever touch | [Canaries](../../rust/crates/spud-agent/docs/CANARY.md) |

## First-week checklist

| Day | Do this | Good sign |
|---|---|---|
| **1** | Manager, gateway, console and **one** sensor. Everything in shadow. | The sensor shows as delivering |
| **2** | Turn on the daily backup. Verify one. Set up the off-machine copy. | `verify-backup --full` exits 0 |
| **3** | Add two or three more sensors. Mark the critical ones `protected`. | Each is within the 32 MB design target (helpers included) and half a core, or within the 40 MB Black Box working ceiling with a measured reason |
| **4** | Label your networks under `[flow]`. Turn on flow export. | The collector's record shows flows arriving |
| **5** | Read every case so far. Add **one** `routine.*` entry for something you recognize. | That noise stops, and nothing else does |
| **6** | Set up your phone: [access](DEVICE-ACCESS.md) and the test message. | Both work away from home |
| **7** | Rehearse a restore. Read the week's briefs. Decide what to add next. | You trust what you see |

Then leave it alone for a week. Extra detection layers, a model and containment can all wait until
the ordinary days look ordinary.
