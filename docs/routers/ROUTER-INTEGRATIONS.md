# Router telemetry for SpudGuard

[Operator field manual](../runbooks/README.md) · [Sizing](../runbooks/HARDWARE-AND-SIZING.md) · [Troubleshooting](../runbooks/OPERATIONS-TROUBLESHOOTING.md)

Start with **one routed LAN and one exporter**. First establish that the collector decodes flows. Add event logging or DNS context only when the source produces the format shown below. These are configuration recipes for a new installation. Validate each router model and firmware locally before relying on coverage.

| Source | Destination in this example | What the manager can read |
| --- | --- | --- |
| NetFlow v9 or IPFIX (wire version 10) over UDP | `spud-flowd` on `192.0.2.10:2055` | Detector alerts in `alerts.jsonl` via `[feeds.flow]` |
| UniFi Network system events in Common Event Format (CEF) over UDP | `spud-feedsd` on `192.0.2.10:5515` | Projected events in `unifi.jsonl` via `[feeds.unifi]` |
| Existing compatible DNS metadata exporter | `spud-dns-fetch` writes a local file for `spud-feedsd` | A validated 15-minute snapshot via `[feeds.dns]`, for case context only |
| Ordinary firewall, resolver or system syslog | Separate private syslog server on `192.0.2.20:5514` | No direct feed. Correlate by timestamp and client address during review. |

**Compatibility boundary.** The UDP event parser requires the CEF vendor `Ubiquiti` and product `UniFi Network`. It looks for `CEF:` starting at byte offset 0 through 1,024. There is no generic `[feeds.syslog]` table, DNS query-log listener, NetFlow v5 input or sFlow input. Keep unsupported formats on the separate server. Changing a vendor label would falsify provenance.

## Prepare the receiving host

1. Save the current configurations and record which services and destinations already exist. Arrange console access. Use a dedicated link or isolated management segment. The addresses here are documentation placeholders. Replace them consistently, including the exporter source `192.0.2.1` and the observed client subnet `198.51.100.0/24`.
2. Permit only each configured sender to its specific destination and UDP port. Check the address used on the wire. The exporter, the client inside a record and the sender of CEF may have different addresses. UDP source filtering cannot authenticate a device. Keep listeners off the public internet.
3. Use the packaged service accounts and units. Keep private state directories `/var/lib/spud-flow` and `/var/lib/spud-feeds` owned by their respective writers, mode `0700`. Pre-create the separate `-out` directories below, each owned by its writer with the manager's group and mode `2750`. Shared outputs are `0640`. Keep one writer per file and use regular files without links. Keep the daemon JSON files root-owned and readable by their respective service groups only (`0640`).
4. Keep the units' `IPAddressDeny=any`. Under `[Service]` in the flow unit's site drop-in, use `IPAddressAllow=192.0.2.1` and `ReadWritePaths=/var/lib/spud-flow-out` on separate lines. For the CEF receiver, set its own `IPAddressAllow=192.0.2.1` to the actual event sender. The feeds unit already permits writes to its output directory. For a files-only receiver without an outbound collector, use `PrivateNetwork=yes` instead of adding a network allowance. Reload the unit definitions after approved edits.

### 1. Collect flows

Use this JSON in `/etc/spud-flow/flowd.json`. The management interface sends exports. The gateway has another address on the client LAN.

```json
{
  "flow": {
    "bind": "192.0.2.10:2055",
    "allowed_exporters": ["192.0.2.1/32"],
    "listener_id": 1
  },
  "site": {
    "network": [{"name": "Clients", "cidr": "198.51.100.0/24", "untrusted": true}],
    "gateway_addresses": ["192.0.2.1", "198.51.100.1"],
    "admins": []
  },
  "shared_output_dir": "/var/lib/spud-flow-out",
  "alerts": "/var/lib/spud-flow-out/alerts.jsonl",
  "health": "/var/lib/spud-flow/health.json",
  "health_interval_secs": 30,
  "state": "/var/lib/spud-flow/detector-state.json",
  "state_interval_secs": 300,
  "state_max_age_secs": 604800
}
```

- Bind to a configured local address. An empty exporter list rejects everything. The collector identifies v9 and IPFIX from each datagram. Leave the built-in limits alone.
- Use the actual trust classification of the LAN. Networks match in order. Source addresses outside these networks and exact gateway source addresses are excluded from flow rules. Add only verified gateway addresses. A host ending in `.1` has no automatic exemption.
- The example leaves `gateway_subnets` unset. SpudGuard therefore reports unknown gateway coverage for routable pairs. Named networks alone cannot tell it what the gateway routes. Only where the topology is verified, list directly attached networks as canonical CIDRs in `site.gateway_subnets` and the manager’s `[flow] gateway_subnets`. Keep observation gaps explicit.
- The example omits optional per-flow recording. If local retention is approved, `records` takes an absolute private path outside the shared directory. `max_record_file_bytes` (1 MiB to 4 GiB) and `keep_rotated_files` (1 to 16) bound record rotation. Budget separately for the continuously appended alert file. Preserve alert evidence and the manager's reading position.

### 2. Add UniFi CEF or DNS context when available

The example `/etc/spud-feeds/feedsd.json` combines **two independent inputs**. Remove the entire `unifi` or `dns` member if unused, fixing the comma. With neither input, skip this daemon for this recipe. Flow export works independently.

```json
{
  "state_dir": "/var/lib/spud-feeds",
  "output_dir": "/var/lib/spud-feeds-out",
  "health_interval_secs": 30,
  "unifi": {
    "allowed_sources": ["192.0.2.1"],
    "output": "unifi.jsonl",
    "mapping_version": 2,
    "udp": {
      "bind": "192.0.2.10:5515",
      "stream": "0123456789abcdef0123456789abcdef",
      "rate_per_second": 50,
      "burst": 200
    }
  },
  "dns": {
    "site_id": "example-site",
    "source_label": "example-resolver",
    "snapshot": "dns-context.json",
    "files": [{"name": "producer", "path": "/var/lib/spud-dns-fetch-out/dns.jsonl"}]
  }
}
```

**CEF.** Use exact canonical addresses without CIDR suffixes (1 to 16). Replace the example stream with a fresh, unique 32-character lowercase hexadecimal identifier for this listener. Keep it stable across restarts. The default per-source limit is 50 datagrams per second with a burst of 200. Confirm the manager accepts mapping version 2 before changing an older receiver.

**DNS.** Start only with an existing restricted `metadata-v2` export over pinned SSH. The fetcher needs its own private state, verified host pin and dedicated restricted identity. Set its `output` to the exact `files[0].path` above, make it readable by the receiver and match both `site_id` and `source_label` to the producer. Check the installation's private fetch configuration with `spud-dns-fetch --config /etc/spud-feeds/dns-fetch.json --check`. A normal fetch writes a recorded line containing `received_at` and a `document` with `summary` and `cases`. The receiver publishes the validated summary alone. Raw Unbound and dnsmasq lines cannot substitute for this export. Without the exporter, omit both DNS sections and keep any permitted resolver logs separate.

### 3. Connect the manager

Merge the applicable sections into the existing private `site.toml` owned by the manager (`0600`, parent `0700`). Keep one top-level `schema` and one copy of each table. Preserve existing site and sensor settings. Omit `[feeds.unifi]` and `[feeds.dns]` unless those outputs exist. For a flow-only install the only feed needed here is `[feeds.flow]`.

```toml
schema = 1

[flow]
gateway_addresses = ["192.0.2.1", "198.51.100.1"]
admins = []

[[flow.network]]
name = "Clients"
cidr = "198.51.100.0/24"
untrusted = true

[feeds]

[feeds.flow]
path = "/var/lib/spud-flow-out/alerts.jsonl"
new_path_start = "beginning"

[feeds.unifi]
path = "/var/lib/spud-feeds-out/unifi.jsonl"
new_path_start = "beginning"
stale_after_seconds = 900
receiver_health = "/var/lib/spud-feeds-out/receiver-health.json"

[feeds.dns]
snapshot = "/var/lib/spud-feeds-out/dns-context.json"
stale_after_seconds = 1200
```

The manager labels flow addresses from its own ordered `[flow]` networks. Keep them aligned with the collector's `site.network`. Replaying alerts after changing those labels can produce new event IDs. The manager reads **alerts**, never the private flow record stream.

For the two event files, `beginning` is the default. `end` skips existing bytes only at a previously unseen path. A configured event-file stale limit accepts 60 to 604800 seconds. The example leaves it off for a naturally quiet flow alert file. `receiver_health` requires a stale limit and understands the feeds receiver's schema. Use the flow collector's own health record separately. DNS uses `snapshot`, with a 60 to 86400 second limit.

### 4. Check before sending traffic

For an installation using the supplied units, run only the checks for the daemons selected above.

```sh
sudo -u spud-flow /usr/local/libexec/spudguard/spud-flowd --config /etc/spud-flow/flowd.json --check
sudo -u spud-feeds /usr/local/libexec/spudguard/spud-feedsd --config /etc/spud-feeds/feedsd.json --check
```

Require `config_ok` at the end of each check. The flow check also inspects the shared directory and any existing alert file. These checks bind no sockets and do not validate the manager file. In an approved change window, start the selected collectors, apply **one** router recipe, verify the output, then load the merged site file at manager startup. The supplied collector units have no install target. Leave automatic startup policy unchanged.

## Router recipes

Use ordinary, authorized traffic crossing the chosen interface for acceptance. Prefer the client side of address translation so the original address remains visible. A switched conversation on one LAN may never traverse the gateway. Recording both the LAN and WAN sides can count the same activity twice.

### OPNsense

1. In **Reporting → NetFlow**, select the routed LAN, set **Version** to **9**, and enter `192.0.2.10:2055` under **Destinations**. Confirm the entry and apply. Keep any existing local Insight destination. The [native exporter](https://docs.opnsense.org/manual/how-tos/netflow_exporter.html) documents v5 and v9. Use v9 here. IPFIX requires a separate compatible exporter.
2. In **System → Settings → Logging → Remote**, add a [remote destination](https://docs.opnsense.org/manual/settingsmenu.html) using UDP, host `192.0.2.20`, port `5514`. Select the firewall filter log (`filterlog`) and, if needed, Unbound. Leaving applications empty forwards everything. Save and apply.
3. Confirm a previously logged firewall event appears at the separate sink. For an approved, brief DNS diagnostic, enable **Log Queries** in **Services → Unbound DNS → Advanced**, confirm a routine lookup appears, then restore the prior setting. [Unbound logging](https://docs.opnsense.org/manual/unbound.html) exposes client addresses and names and can slow the resolver. Leave reply logging off unless specifically needed.
4. Check that the collector receives templates and records. If volume looks doubled, review the selected interfaces and [ingress versus egress coverage](https://docs.opnsense.org/manual/netflow.html) before changing capture direction.

### pfSense

1. Install **softflowd** through the available packages list under **System**. In **Services → softflowd**, select one inside interface. Set **Host** to `192.0.2.10`, **Port** to `2055` and **NetFlow Version** to `9`. Enable the instance and save. Avoid duplicating an existing flow exporter on that interface.
2. Check exporter statistics with `softflowctl -c /var/run/softflowd.igc0.ctl statistics`, substituting the actual interface name for `igc0`. Compare exported traffic with decoded records after flows expire. See [Netgate's softflowd recipe](https://docs.netgate.com/pfsense/en/latest/recipes/netflow-with-softflowd.html).
3. In **Status → System Logs → Settings**, enable [remote logging](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html). Select a source address reachable from the log server, add `192.0.2.20:5514` to **Remote Log Servers**, and select **Firewall Events** and optionally **DNS Events**. Save and confirm receipt at the private sink. DNS service messages alone do not establish per-client query visibility.

### OpenWrt

1. Install the distribution's `softflowd` package if available for the router. Merge the following values into **one** `config softflowd` section in `/etc/config/softflowd`. Substitute the interface that actually carries the routed clients. The [package example](https://raw.githubusercontent.com/openwrt/packages/master/net/softflowd/files/softflowd.config) uses v5 and sampling. Check the installed [service script](https://raw.githubusercontent.com/openwrt/packages/master/net/softflowd/files/softflowd.init) for the same option names.

   ```text
   config softflowd
       option enabled '1'
       option interface 'br-lan'
       option host_port '192.0.2.10:2055'
       option export_version '9'
   ```

2. Record the existing `sampling_rate` and `track_ipv6` settings. A sampled exporter may miss a short exchange. Apply with `/etc/init.d/softflowd restart` in the agreed window. Check load and exported records before adding interfaces.
3. **Alternative IPFIX path.** If an approved host with access to the monitored link already has [YAF](https://tools.netsa.cert.org/yaf/docs.html), use its interface and actual sender address. An example foreground invocation is `yaf --live pcap --in br-lan --out 192.0.2.10 --ipfix udp --ipfix-port 2055 --uniflow`. Confirm that the installed build supports these switches. Use one exporter per observation point. If YAF runs on a separate host, allow its address in the flow JSON and unit. Keep the gateway exclusions tied to the router itself.
4. For [logd remote forwarding](https://raw.githubusercontent.com/openwrt/openwrt/main/package/system/ubox/files/log.init), set `option log_remote '1'`, `option log_ip '192.0.2.20'`, `option log_port '5514'` and `option log_proto 'udp'` on separate lines in the existing `config system` section of `/etc/config/system`. Preserve any current forwarding arrangement. Apply with `/etc/init.d/log restart`. Check the sink for a routine system message.
5. For a short approved [dnsmasq query-log check](https://openwrt.org/docs/guide-user/base-system/dhcp_configuration), set `option logqueries '1'` in the relevant `config dnsmasq` section of `/etc/config/dhcp`. Restart dnsmasq during the window, check a routine lookup and restore its previous setting and service state. The log server can now see queried names. Keep retention and access narrow.

### MikroTik RouterOS

1. In **IP → Traffic Flow**, select the monitored interface. Review the [IPFIX fields](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traffic-flow/) for source and destination addresses, ports, protocol, packet and byte counters and timing. Leave existing programs' targets intact.
2. For a new setup with a LAN interface named `bridge`, these RouterOS commands enable flow export and add one [IPFIX target](https://manual.mikrotik.com/docs/cli-reference/ip/traffic-flow/target/). Substitute the actual interface and an address assigned to the router. If Traffic Flow is already running, preserve its interface selection and avoid adding a duplicate target.

   ```text
   /ip/traffic-flow/set enabled=yes interfaces=bridge
   /ip/traffic-flow/target/add src-address=192.0.2.1 dst-address=192.0.2.10 port=2055 version=ipfix
   /ip/traffic-flow/target/print
   /ip/traffic-flow/monitor duration=3
   ```

3. Compare `finished-flows` over time with collector records. Hardware-offloaded traffic can bypass CPU accounting. Record the gap and avoid changing acceleration settings as a diagnostic shortcut.
4. Add a separate [remote logging action](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/) for existing firewall log entries. Check for a name collision first. A logging topic forwards only messages already generated. Verify the sender and timestamps at the private sink.

   ```text
   /system/logging/action/add name=routerlogs target=remote remote=192.0.2.20 remote-port=5514 remote-log-format=syslog
   /system/logging/add topics=firewall action=routerlogs
   ```

   RouterOS CEF has a different producer from UniFi. Keep it on the external logging path too.

### UniFi and EdgeRouter

**UniFi Network**

1. On a supported gateway, go to **Settings → CyberSecure → Traffic Logging**, enable [NetFlow (IPFIX)](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network) and set the collector to `192.0.2.10`, UDP port `2055`. This export is sampled. Compare sustained ordinary traffic over multiple intervals.
2. Open **Integration → System Logging / SIEM** and select **SIEM Server**. Choose the required [system log categories](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration), beginning with security events. Set the destination to `192.0.2.10:5515` for UDP CEF. Confirm that the process sending events uses the exact address permitted by the feeds unit and JSON. The flow exporter can use a different address.
3. Confirm both transport acceptance and successful CEF projection. Check for a matching event with a known time in the manager. Traffic logging and system event export are different channels. If a device offers only plain syslog, send it to the external sink and omit the UniFi feed.

**EdgeRouter running EdgeOS**

1. Check the local configuration tree for `system flow-accounting netflow version 9`. The following [community-documented EdgeOS syntax](https://community.ui.com/questions/EdgeRouter-Netflow-Configuration-Guide-Removed/8dec410d-87a6-483b-bc8a-cb0ee2556b4a) varies with firmware. For an unused configuration, enter configuration mode and stage these lines, substituting your inside interface. Stop if v9 is absent.

   ```text
   set system flow-accounting interface eth1
   set system flow-accounting netflow version 9
   set system flow-accounting netflow server 192.0.2.10 port 2055
   ```

2. Review the pending configuration for unrelated changes. Commit only the approved changes, verify forwarded traffic, router CPU and decoded flows, then save the accepted configuration. Restore the previous version if service quality degrades.
3. In the **System** settings, choose **Log to remote server** and enter `192.0.2.20` and port `5514`. See the [EdgeOS user guide](https://dl.ui.com/guides/edgemax/EdgeOS_UG.pdf). Confirm ordinary syslog at the private sink. EdgeOS logs do not qualify for the UniFi feed.

## Prove the path and diagnose gaps

Compare two health snapshots from the **same process start** spanning a template refresh and normal flow expiry. Use private copies of counters, timestamps and relevant event IDs for the change record. Keep raw logs, addresses and device claims private.

| Observation | What to check next |
| --- | --- |
| No change in `datagrams` in `/var/lib/spud-flow/health.json` | Check `generated_at_unix`, `stopped`, listener address, router target, source address, service allowance and firewall. Confirm packets traverse the selected interface. |
| Datagrams increase but `records` stays flat | Compare `datagrams_accepted`, `datagrams_refused`, `templates_installed` and `templates_refreshed`. Require UDP v9 or IPFIX, a stable source and observation domain, and matching address families in each record. Arrange template refresh before the default 1,800-second template expiry. |
| Records increase but alerts stay at zero | This can be normal. Check source visibility before NAT, site network order and gateway exclusions. Compare `alerts_written` with the actual shared alert file only when a detector emits one. |
| Totals look incomplete | Check sampling, visibility, `suspected_missing`, `sequence_uncertain`, `output_failures` and `socket_drops_status`. When that status is `unknown`, even zero `socket_drops` is inconclusive. Describe coverage as partial. |
| CEF arrives without events | In `/var/lib/spud-feeds/health.json` inspect `udp.source_not_allowed`, `udp.rate_limited`, `udp.accepted`, `udp.refused`, `udp.retention_only_not_written` and `udp.events_written`. Check for `missing_cef` and `unexpected_vendor_or_product`. Compare `udp.last_datagram_at` with `udp.last_event_written_at`. A recent accepted datagram may still fail parsing. |
| The manager is behind or reports a quiet feed | Check shared path and permissions, `bytes_behind` and schema refusals. For a caught-up UniFi file older than its threshold, a fresh running receiver with recent accepted traffic can produce `quiet`. This alone cannot prove valid event delivery. |
| DNS context missing or stale | Check the fetcher's `status.json`, receiver input `dns:producer`, snapshot time and manager `feeds.dns.state` plus `summary_status`. Even an unavailable source can produce a fresh snapshot. Case context requires a matching configured sensor address. Query names and answers are absent from the snapshot. |

**Acceptance.** Record which interfaces and address families were observed and which were skipped. Confirm forwarding and management access still work. Mark the manager alert path unverified until an actual alert has been followed successfully. Never manufacture an incident to make the count rise. Router observations cannot establish sensor identity or authorize a block. Automated containment remains on hold through Stage A3 and Stage A4 qualification.

**Rollback.** Disable only the new export destinations or logging rules, reverse temporary query logging and restore prior interface settings. Restore the saved site and service configuration in the approved window. Preserve shared alert files, detector state, stream IDs, reading positions and evidence. Recheck ordinary routing, DNS, the original destinations and manager health.

**Source checks for maintainers.** In `rust/crates`, compare `spud-flow/src/{service,config,site,model}.rs`, `spud-feeds/src/{service,cef,unifi,dns_fetch}.rs`, both packaged units and `spudd/src/{site,feeds,flow_alerts,dns_context}.rs` when updating these recipes. The manager's DNS reader accepts context in this build even if an older installation note says otherwise.
