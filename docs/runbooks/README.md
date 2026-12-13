# SpudGuard operator field manual

**An alert just arrived.** Record the case ID, UTC time, signal code and affected sensor. Check [manager health](OPERATIONS-TROUBLESHOOTING.md#manager-health) and [preserve the incident window](INCIDENT-RUNBOOKS-16-SCENARIOS.md#preserve-evidence). If harm is ongoing, have a second operator preserve records while the owner directs containment. Keep gaps and conflicting evidence in the case.

**An expected alert never arrived.** Start with [sensor silence](OPERATIONS-TROUBLESHOOTING.md#sensor-silence) or [router telemetry](OPERATIONS-TROUBLESHOOTING.md#telemetry). If the manager already has the case, check [Quiet Hours and phone delivery](OPERATIONS-TROUBLESHOOTING.md#notifications).

## Find an incident

Use the first question to choose a runbook. Each link leads to the exact signal codes, corroboration checks, evidence sources, manual response, recovery and tuning guidance. For an unfamiliar code, search the [complete scenario manual](INCIDENT-RUNBOOKS-16-SCENARIOS.md) for the literal code.

| Observation | First question |
| --- | --- |
| [Repeated sign-in failures](INCIDENT-RUNBOOKS-16-SCENARIOS.md#external_brute_force_no_success--password-guessing-or-refused-sign-ins-no-success) | Do local logs show any success from the same outside address? |
| [Successful login after failures](INCIDENT-RUNBOOKS-16-SCENARIOS.md#brute_force_then_login_success--a-login-that-worked-after-password-guessing) | Is the account, key or source new to this machine? |
| [Unexpected administrator access](INCIDENT-RUNBOOKS-16-SCENARIOS.md#unauthorized_root_shell_or_priv_esc--a-root-shell-or-gain-of-privilege-nothing-explains) | Did the process actually gain privilege, and what started it? |
| [New service, scheduled task or listener](INCIDENT-RUNBOOKS-16-SCENARIOS.md#service_or_cron_persistence--a-service-scheduled-task-or-listener-was-added) | Does an approved installation explain the exact path and content? |
| [Account, key or login policy change](INCIDENT-RUNBOOKS-16-SCENARIOS.md#trust_or_account_tampering--a-login-key-sign-in-setting-or-account-was-changed) | Which session made the change? |
| [Secret or decoy access](INCIDENT-RUNBOOKS-16-SCENARIOS.md#secret_or_canary_decoy_access--a-watched-secret-was-read-or-a-decoy-was-touched) | Does a second record identify the same program, user or peer? |
| [Rapid activity across machines](INCIDENT-RUNBOOKS-16-SCENARIOS.md#agentic_automated_attacker_burst--attack-steps-faster-and-wider-than-a-persons) | Which sensor recorded a successful login or suspicious process? |
| [Several intrusion steps on one machine](INCIDENT-RUNBOOKS-16-SCENARIOS.md#cross_source_intrusion_chain--several-intrusion-steps-on-one-machine) | Do distinct records identify the same machine at every step? |
| [One device contacting many neighbors](INCIDENT-RUNBOOKS-16-SCENARIOS.md#internal_lan_lateral_sweep--one-inside-device-trying-many-others) | Can a sensor confirm the activity and inventory identify the device? |
| [Contact with a listed address](INCIDENT-RUNBOOKS-16-SCENARIOS.md#outbound_c2_or_threat_intel_contact--contact-with-a-listed-or-control-server-address) | Which program initiated contact, and did it get a reply or repeat? |
| [Unusual upload or DNS pattern](INCIDENT-RUNBOOKS-16-SCENARIOS.md#suspected_data_exfiltration_or_dns_tunnel--data-may-be-leaving-the-network) | How does this compare with normal backups, sync and uploads? |
| [Attempt against an exposed service](INCIDENT-RUNBOOKS-16-SCENARIOS.md#gateway_exploit_against_exposed_service--an-exploit-attempt-against-an-exposed-service) | What did the target service record at that time? |
| [Security tool or sensor went silent](INCIDENT-RUNBOOKS-16-SCENARIOS.md#defense_tool_tampering_or_sensor_blinded--a-defence-tool-was-stopped-changed-or-blinded) | Does another source confirm the outage outside planned maintenance? |
| [Backup or storage destruction](INCIDENT-RUNBOOKS-16-SCENARIOS.md#storage_or_backup_tampering_ransomware--snapshots-backups-or-storage-are-being-destroyed) | Which account and deletions appear in the storage audit? |
| [Unexpected device](INCIDENT-RUNBOOKS-16-SCENARIOS.md#rogue_or_unexpected_lan_device--a-device-that-should-not-be-here) | Can the owner identify it, and did it reach a sensitive network or service? |
| [New exposure or known affected service](INCIDENT-RUNBOOKS-16-SCENARIOS.md#kev_exploited_service_exposure--a-service-with-a-known-hole-or-newly-exposed) | Is the installed build still affected after vendor fixes, and is it reachable? |

## Response limits

- **Keep automatic containment on hold.** Stage A3 covers address blocking and Stage A4 covers guest containment. Neither is qualified for automatic use here. Before an authorized [manual change](INCIDENT-RUNBOOKS-16-SCENARIOS.md#manual-containment), verify the target, preserve an independent access path and prepare [release and rollback](INCIDENT-RUNBOOKS-16-SCENARIOS.md#release).
- **Treat the catalogue as guidance.** Optional scenario review defaults off and records shadow decisions only. A mode or a [proposal floor](INCIDENT-RUNBOOKS-16-SCENARIOS.md#tune-a-proposal-floor) grants no permission. No shipped program runs `collect_evidence` or `exact_undo_fix`. Their offline Stage A4 helpers are library code behind a verified lease or Q2 hold and a fresh owner hardware approval (user presence and verification) bound to the exact plan. The manager's ordinary path still refuses them with `no_active_lease_known` and `no_fix_proposed`.
- **Protect the Black Box.** An authorized [manual pull](OPERATIONS-TROUBLESHOOTING.md#preserve-an-incident-window) is separate from automated response. Check the returned records and their coverage. Clearing remains blocked, including when [storage is full](OPERATIONS-TROUBLESHOOTING.md#black-box).
- **Verify recovery before closing.** Confirm release, service health, sensor reporting and any required credential rotation. For damaged storage, verify an independent recovery point with an [isolated restore drill](OPERATIONS-TROUBLESHOOTING.md#restore-drill).

## Set up and operate a site

1. [Size the manager, sensors and backups](HARDWARE-AND-SIZING.md). Treat profiles as estimates. The manager and gateway apply the saved program plan at their next start. Sensor budgets and service limits are applied by hand, one machine at a time. [Measure one sensor and its helpers](HARDWARE-AND-SIZING.md#measure-the-sensor-and-its-helpers-together) before expanding.
2. [Check enrollment and mutual TLS](OPERATIONS-TROUBLESHOOTING.md#enrollment-and-mtls). Confirm a new sensor record reaches the manager under the intended identity.
3. [Prepare the receivers](../routers/ROUTER-INTEGRATIONS.md#prepare-the-receiving-host), then choose [OPNsense](../routers/ROUTER-INTEGRATIONS.md#opnsense), [pfSense](../routers/ROUTER-INTEGRATIONS.md#pfsense), [OpenWrt](../routers/ROUTER-INTEGRATIONS.md#openwrt), [MikroTik RouterOS](../routers/ROUTER-INTEGRATIONS.md#mikrotik-routeros) or [UniFi and EdgeRouter](../routers/ROUTER-INTEGRATIONS.md#unifi-and-edgerouter). Keep ordinary syslog on a separate receiver. [Verify each handoff](../routers/ROUTER-INTEGRATIONS.md#prove-the-path-and-diagnose-gaps).
4. [Read the metrics](OPERATIONS-TROUBLESHOOTING.md#metrics) over a normal busy period. Use the [troubleshooting guide](OPERATIONS-TROUBLESHOOTING.md) for [SQLite contention](OPERATIONS-TROUBLESHOOTING.md#sqlite), [model provider sign-in](OPERATIONS-TROUBLESHOOTING.md#provider-sign-in) and delivery faults.

Keep incident details, screenshots, raw logs and configuration private. Share only sanitized fault codes, time intervals and the scope of any remaining gap.
