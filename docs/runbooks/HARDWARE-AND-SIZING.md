# Hardware, worker counts and storage

[Operator index](README.md) · [Router inputs](../routers/ROUTER-INTEGRATIONS.md) · [Troubleshooting](OPERATIONS-TROUBLESHOOTING.md)

Start with one sensor. Watch a busy period, catch-up after an interruption and a backup before adding the next group. **A machine count is a planning estimate.** A single busy resolver can generate more records than a roomful of idle machines.

## Choose a starting point

Allow room on the host for the OS and other services. The program budget is for one manager or gateway process. The Black Box lives on each sensor's disk.

| Installation | Host to consider | Program plan | Sensor storage |
| --- | --- | --- | --- |
| Small pilot | Raspberry Pi 4 or 5 with a USB SSD, or an N100 mini-PC, 2–4 GB RAM | `Lightweight`, 1 runtime thread, 256 MiB | 2–5 GiB each. Start without model review. |
| Home lab, 5–20 sensors | 4–8 cores, 8–16 GB RAM, SSD | `Balanced`, 4 workers, 512 MiB | Start at 5 GiB. Budget any local 7B–14B reviewer separately. |
| Several VLANs, 20–64 sensors | 8–16+ cores, 32–64 GB RAM, SSD storage for state and a separate backup destination | `HighThroughput`, 8 workers, 2 GiB. Consider a `Custom` plan with 16 workers and 8 GiB at the upper end. | Allow up to 10 GiB on the busiest sensors. Size the rest by measured writes. |

For the prebuilt packages, check for 64-bit Linux (`aarch64` or `x86_64`), systemd and glibc 2.39 or newer. Check the release requirements again when you change builds. Use an SSD for the write-heavy state. Keep a backup off the machine.

**Leave enrollment headroom.** The fleet list accepts 64 machines and the gateway registry accepts 64 entries, including retained revoked entries. The manager's sensor input also limits devices to 64. Count a sensor on the manager itself. A plan with 64 active sensors may already be too large for a used registry. Keep old identities and evidence intact.

## What changes the running system

**The manager and gateway read the plan at startup.** `spudd` uses the private `host-resources.json` in its state directory when one is saved. Otherwise it uses the site file's optional `[host_resources]` section, and otherwise the built-in `lightweight` plan. The section is commented out in `rust/site.example.toml`, so a new installation keeps the lightweight single-worker runtime. `SPUDD_WORKER_THREADS` (`single`, `auto` or 1–64) and `SPUDD_MEMORY_BUDGET_MIB` (128–65536) override the plan for that process only and are never saved. One worker selects Tokio's current-thread runtime. Two or more select the multi-thread runtime. The plan also sizes the hot SQLite cache: 256 KiB below a 256 MiB budget, otherwise one eighth of the budget up to 256 MiB. Health reports the settings actually in force. The resource ceiling never widens the separate single-flight model review policy.

`spudctl resources show|set-host|set-sensor|reset-sensor|render-dropin` edits the same plan. Every change prints the proposed plan and saves nothing until you add `--apply`. The console's resource editor is off by default. Both the console and the manager's `[console_changes]` must set `allow_resource_tuning = true`, and an edit needs an unlocked admin session. The console and `spudctl` share one writer lock. **Nothing here changes a running service.** A restart applies the program runtime. `render-dropin` prints a systemd drop-in or sensor configuration snippet for you to review and apply by hand, one machine at a time, with an operator present and before-and-after measurements.

| Plan value | Workers | Blocking pool limit | Memory MiB | CPU cores | Rendered high / max / quota |
| --- | ---: | ---: | ---: | ---: | --- |
| `lightweight` | 1 | 4 | 256 | 1 | 230M / 256M / 100% |
| `balanced` | 4 | 8 | 512 | 2 | 460M / 512M / 200% |
| `high_throughput` | 8 | 16 | 2048 | 4 | 1843M / 2048M / 400% |
| `custom` example | 16 | 32 | 8192 | 8 | 7372M / 8192M / 800% |

`Custom` starts at Lightweight values. A preset label alone never fills missing fields in a saved plan. Fixed counts accept 1–64, `"auto"` clamps available parallelism to 1–64, and `"single"` selects one. The blocking pool accepts 2–128, program memory 128–65536 MiB and CPU 0.25–64 cores. Raising a cgroup quota alone cannot create workers: change the plan and restart. Do not run two managers against the same state to gain parallelism.

### A complete planning example

This is the version 1 format of `host-resources.json`. `spudctl resources ... --apply` writes it to the service's private state directory. The same fields can instead sit under `[host_resources]` in the site file. They do not belong in the fleet list or the sensor configuration. The private store uses an existing protected directory and saves files with mode 0600. The strict parser limits the document to 128 KiB. Each exact sensor name replaces **all** five defaults for that device. The 256-override schema limit does not raise the enrollment limit.

```json
{
  "schema_version": 1,
  "program_host": {
    "preset": "custom",
    "threads": {"fixed": 16},
    "max_blocking_threads": 32,
    "memory_budget_mib": 8192,
    "cpu_cores": 8.0
  },
  "sensor_defaults": {
    "ram_target_mb": 32,
    "ram_ceiling_mb": 40,
    "cpu_cores": 0.5,
    "blackbox_max_mib": 5120,
    "worker_threads": 1
  },
  "sensors": {
    "sensor-a": {
      "ram_target_mb": 32,
      "ram_ceiling_mb": 32,
      "cpu_cores": 0.5,
      "blackbox_max_mib": 10240,
      "worker_threads": 1
    }
  }
}
```

### Inspect the actual sensor plan

Use the installed CLI with an existing, trusted fleet list. Replace `sensor-a` with one listed name. Keep the output private.

```sh
spudctl --help
spudctl --help-fleet
spudctl fleet plan --list /etc/spudctl/fleet.toml --machine sensor-a
```

1. Look for one matching row under `machines`. Inspect its `dropins` and generated configuration. The plan contacts no machine. Neither `config-check` nor `json-check` validates the resource-plan schema.
2. For an endpoint, the shipped unit uses `MemoryHigh=24000000`, `MemoryMax=32000000`, `MemorySwapMax=0` and `CPUQuota=50%`. A fleet machine with `role = "main"` and no explicit limits instead gets **40 MiB high and 48 MiB max** for its local sensor, also at 50%. These cgroup settings establish no RSS exception.
3. To model a per-host override, put this single line directly inside the intended existing `[[machine]]` entry, before any nested table. Replace any previous `limits` entry. This example keeps the endpoint limits.

```toml
limits = { memory_high = 24000000, memory_max = 32000000, cpu_quota_percent = 50 }
```

4. Repeat the plan. Check the generated `20-limits.conf` against your change record. The fleet install step manages this file. A routine `fleet upgrade` replaces the program and configuration as needed and does not reinstall the unit limits. The fleet generator also lacks a Black Box field. Review the full proposed configuration before replacing a customized sensor file.
5. For an enrolled machine with an approved management connection, read its current status. This command contacts the configured systems.

```sh
spudctl fleet status --list /etc/spudctl/fleet.toml --machine sensor-a
```

Check `running_is_installed`, `delivered_since_start`, `last_contact_age_seconds`, `failing_sources`, `restarts` and `waiting_records`. A null or unknown result leaves the check open. `memory_current` reports a cgroup reading.

## Review a systemd drop-in

The shipped shadow manager and gateway each have a 256M ceiling and 25% CPU quota. The console adds 128M and 15%. The optional flow service adds 256M and 25%, the feeds service 64M and 10%, and the shadow backup job 256M and 25% while running. These six memory limits total **1216 MiB** before the OS, other jobs, local sensors and any model. Sum the limits of the services you actually run. Leave room for concurrent work.

The following example is for **one approved shadow manager change** during an attended maintenance window. Keep the frozen flow defaults. Sensor limit increases require their own reviewed release, one machine at a time, with before-and-after measurements and a receipt.

1. Save the current settings and health privately. Check that the unit is running, that the new file name is unused and that no other drop-in conflicts. Check the guest and parent slice limits too.

```sh
unit=spudguard-shadow.service
systemctl cat "$unit"
systemctl show "$unit" -p ActiveState -p DropInPaths -p TasksMax -p MemoryHigh \
  -p MemoryMax -p MemoryCurrent -p CPUQuotaPerSecUSec -p NRestarts
```

2. On systemd 253 or newer, run `sudo systemctl edit --drop-in=60-sizing.conf "$unit"`. Enter only the approved service block above the editor's cutoff. The [systemctl manual](https://man7.org/linux/man-pages/man1/systemctl.1.html) describes the automatic reload on save. The Balanced limits below increase both CPU and memory from the shipped unit.

```ini
[Service]
MemoryHigh=460M
MemoryMax=512M
CPUQuota=200%
```

3. Inspect `systemctl cat "$unit"` again before an approved restart. A reload can already affect resource controls. Check the effective settings and service health afterward.

```sh
sudo systemctl restart "$unit"
systemctl is-active "$unit"
systemctl show "$unit" -p MemoryHigh -p MemoryMax -p CPUQuotaPerSecUSec \
  -p TasksCurrent -p TasksMax -p NRestarts
```

Expect 460 MiB high, 512 MiB max and two CPU-seconds per second. [systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html) use binary units for `M`. `MemoryHigh` applies reclaim pressure and `MemoryMax` can lead to an out-of-memory kill. Compare `TasksCurrent` to the shipped manager's `TasksMax=16` before considering any future worker increase.

4. If delivery stalls or resource failures appear, stop expansion. Confirm that the drop-in is exactly the new file you own. Rename only that file to an unused name ending in `.disabled`, then restore the previous service settings. Recheck the original health and limits. Keep the failed change and its logs.

```sh
drop=/etc/systemd/system/spudguard-shadow.service.d/60-sizing.conf
sudo mv -n "$drop" "$drop.disabled" && sudo test ! -e "$drop" &&
  sudo systemctl daemon-reload && sudo systemctl restart spudguard-shadow.service
```

## Measure the sensor and its helpers together

Aim for **32,000,000 bytes combined RSS** and **at most 0.5 CPU core on average**. The 40,000,000-byte value in the planning defaults is a working ceiling for a documented Black Box recording or read-out need. Record the measured reason for every excess over target. Keep the half-core limit. A cgroup also charges file cache and other memory, so its limit and current usage cannot establish an RSS fit.

Each sensor's health record also carries `rss_bytes` and `cpu_millicores`: the resident memory of the sensor and of the helpers it started itself, and their average processor use since the previous reading. **Machines** shows these readings next to the sensor's planned RAM, CPU and Black Box budget. The self-report does not see separately managed helper units, and its first reading has no CPU figure. Use the procedure below for a qualifying measurement.

On a cgroup v2 host, start with these read-only observations as an operator allowed to inspect the sensor. Repeat for any separately managed collection helper, including `spud-rootwatch.service` while active.

```sh
unit=spud-agent.service
systemctl show "$unit" -p ControlGroup -p NRestarts -p MemoryCurrent -p TasksCurrent
group=$(systemctl show "$unit" -p ControlGroup --value)
if [ -n "$group" ] && [ "$group" != / ]; then
  cg="/sys/fs/cgroup$group"
  cat "$cg/cpu.stat" "$cg/memory.events"
  while read -r pid; do
    awk -v pid="$pid" '/^Rss:/ {print pid, $2 * 1024}' "/proc/$pid/smaps_rollup"
  done < "$cg/cgroup.procs"
fi
```

- Add the second column of the PID rows for each sample. Include any descendant cgroups and separate helper units, counting each process once. Keep the highest combined sample. Sample during recording, a permitted read-out and normal busy hours. Missing processes, permission errors or unseen short jobs mean incomplete coverage. The kernel documents [per-process memory totals](https://www.kernel.org/doc/html/latest/filesystems/proc.html).
- Read `usage_usec` at both ends of the same timed interval. Sum changes for disjoint groups and divide by elapsed microseconds. For example, 240 million microseconds over 600 seconds is 0.4 core. Include the full CPU time of short-lived helpers. A restart, vanished cgroup or reset invalidates a simple delta. Look for rising `nr_throttled`, `high`, `oom` or `oom_kill`. See the [cgroup v2 counters](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html).
- Record the build, enabled sources, workload, interval, sample coverage, peak combined RSS, mean cores, errors and delivery status. Add one source at a time. If headroom runs out, defer the new source and document any coverage gap. Preserve previously accepted evidence.

## Size the Black Box and the outage spool

A sensor without a `[blackbox]` table has recording off. This example permits neither a remote pull nor a signed clear because pulls are disabled and no `clear_key` is set. This fragment is for a new supervised sensor with a deliberately chosen local recording policy. Preserve existing pull, proof, retention and clear settings when reviewing an existing installation.

```toml
[blackbox]
enabled = true
max_bytes = 5368709120
min_free_bytes = 2147483648
segment_max_bytes = 16777216
segment_max_age_seconds = 3600
report_percent = 80
on_full = "keep_oldest"
allow_pull = false
```

1. Choose `max_bytes` in bytes. Use `2147483648`, `5368709120` or `10737418240` for 2, 5 or 10 GiB. The range is 1 MiB to 10 GiB and each segment must fit. Configure which records go there separately. For example, a `net_conn` source supports `delivery = "blackbox"` for routine traffic. Keep alerts flowing.
2. Validate the complete file as the sensor's service account with `spud-agent --config /etc/spudguard/agent.toml --supervise --check`. Add `--state` to include saved-state checks against an existing installation. Review changes before any restart.
3. Reserve the cap plus free space, spool, database overhead, other files and growth. The normal free-space floor is the larger of 256 MiB and the lesser of the configured floor and approximately 10% of the filesystem. The separate default spool has logical limits of 64 MiB and 16,384 records with 10% reserved for control traffic. A larger Black Box adds no outage spool capacity.
4. Estimate days to the warning from **compressed** growth. A 5 GiB box at 80% warns around 4096 MiB. With 1024 MiB already used and growth of 256 MiB/day, that leaves about 12 days. Check the separate 4096-segment limit and the free-space floor, either of which can bind first.
5. Treat `clear_wanted` as a request for review. With `keep_oldest`, a full box can drop new routine records and count them under `dropped_full`. The local `overwrite_oldest` option discards earlier evidence. Preserve the current policy and use the [recovery procedure](OPERATIONS-TROUBLESHOOTING.md) for `full_waiting` or `paused_free_space`. Never delete segments by hand.

## Plan backups and a restore together

When enabled, the sample shadow backup timer schedules a daily run at 01:15 UTC with up to five minutes of jitter. The service calls `spudd backup-live` with a 2000 ms hold budget and, after success, retains 14 snapshot trees. Each tree contains mutable copies. Sealed objects are shared and pruning these trees leaves the objects in place. Include `publish-order`, `snapshots/` and `objects/` in a protected off-host copy.

Replace the sample sizes below with measured values from your destination.

| Allocation | GiB |
| --- | ---: |
| 14 snapshot trees × 0.75 GiB | 10.5 |
| Shared objects now | 30 |
| One incoming snapshot before pruning | 0.75 |
| Object growth through the next capacity review | 3.75 |
| Scratch for a measured restore on the same volume | 10 |
| **Total before free-space margin** | **55** |

For 20% free space, allocate at least `55 / 0.80 = 68.75 GiB`. Round up and allow for filesystem overhead. Add live state, WAL, logs and the OS if co-located. Size the remote copy for its own retained history. Budget separately for sensor-local data, encrypted configuration and PKI recovery. Keep monitoring growth even after 14 snapshots.

After a successful copy, use `spudd verify-backup --snapshot "$snap" --full` with the absolute published snapshot directory. For an isolated drill, run `spudd restore-live --snapshot "$snap" --state "$target"` as the state owner. Choose a fresh absolute path named `shadow-manager-*` under a private directory outside the backup trees. Compare restored counts and evidence with the verified manifest. Record elapsed time and actual disk use. A restore drill never replaces the live writer.

## Place services and decide when to expand

- **Proxmox VM.** Prefer a dedicated Linux VM when the manager needs its own kernel and isolation from other tenants. Assign reserved memory, CPU headroom and durable storage. Keep the management console private. Route only approved telemetry across VLANs. Keep a second copy away from the hypervisor.
- **Proxmox LXC.** For trusted workloads, consider an unprivileged container. Check that the service sandbox, ownership and cgroup accounting work inside it. Prefer a VM if any required isolation fails. Containers share the host kernel, and `vzdump` excludes bind-mount contents. See the [Proxmox container guide](https://github.com/proxmox/pve-docs/blob/master/pct.adoc).
- **Optional local AI.** Start with model review off. At an idealized four bits per parameter, 7B needs about 3.3 GiB and 14B about 6.5 GiB for weights alone. Add runtime buffers, context cache and quantization overhead. Measure separately on a dedicated inference service. The stock shadow unit has a private network and no model argument. Retain its isolation. For second-line review, pass a models file via `spudd follow --models` and set a positive `max_per_hour` under `[review]`. For an unqualified `investigate` profile without a receipt, choose `mode = "advice"`, keep the default `quiet_only = true`, set `permit_file` and inspect `review.fault`. The second-line reviewer runs one call at a time. Advice grants no response authority.

### Decide whether another group will fit

| Observation | What to check next |
| --- | --- |
| Stale report | Check `generated_at` in manager health. Compare counters only across fresh samples from the same run. |
| Growing queues | Compare `source.bytes_behind` for the alert file, `feeds.agents.bytes_behind` for the sensor input and `waiting_records` on the gateway. When the evidence store fills, acknowledgements can stall upstream. Check free space and sealing progress. |
| Repeated pauses | Compare `holding_batch`, `store_waits`, `paused_polls` and `poll_failures`. For CPU throttling, check the VM or container and parent slice as well as the service. |
| `pressure.paused_now` is true | The optional `spudd follow` flags `--pause-cpu-pressure`, `--pause-memory-pressure` and `--pause-io-pressure` take whole percentages from 1 to 100. A configured Linux pressure metric at its limit or above pauses intake. All configured `some avg60` values must be available and below 80% of their individual thresholds to resume. These are stall measurements, separate from CPU usage. |

Wait for the backlog to drain and confirm fresh delivery and a verified backup. A persistent hold, stale health or new losses mean stop expanding. Keep automatic containment on hold through Stage A3 and Stage A4 qualification.

### Source map

The plan comes from `spud-proto/src/host_resources.rs` and `spud-store/src/host_resources.rs` under `rust/crates`. Check `spudctl/src/cli.rs`, `ops_cli.rs`, `fleet_list.rs` and `fleet.rs` for operator commands and fleet limits. Runtime and storage details are in `spudd/src/main.rs`, `gateway_listen.rs`, `live_console.rs`, `live_review.rs`, `pressure.rs`, `live_backup.rs`, the shipped service units and `rust/sensor.example.toml`.
