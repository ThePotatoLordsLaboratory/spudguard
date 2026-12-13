# Live architecture

The gateway, manager and console are separate `spudd` processes. See the
[system diagram](../../../docs/assets/architecture.svg) and [operator guide](../../../docs/public/GETTING-STARTED.md).

| Process | Reads | Writes |
|---|---|---|
| Gateway | Enrolled sensor connections over mutual TLS 1.3, registry, optional pull tickets | Delivery state and a local export |
| Manager | Source records, gateway export, permitted operator inboxes and site policy | SQLite state, acknowledgements, cases, health, brief and review records |
| Console | Manager state and configured reports | Its own session store and requests, plus enabled bridge operations |

The supplied [manager unit](units/spudguard-shadow.service) has a private network namespace and
allows Unix sockets only. The [console unit](units/spudguard-shadow-console.service) permits
loopback. Optional network calls require separate review. The gateway never needs a console token.

The manager’s per-alert playbooks affect triage. Its [scenario catalogue](../../../docs/SCENARIO-ACTION-PLAYBOOKS.md)
records hypothetical decisions only. A model response cannot authorize a change. The privileged
executor tools are installed separately and remain unqualified.

Each sensor’s local recorder can report storage pressure. A pull copies a limited window.
[Inspection and bridge settings](../../../docs/public/CONFIGURATION.md) distinguish a queued request
from returned evidence and a verified result.

Back up the manager and gateway as a pair. Keep the registry, configuration and key material under
separate private custody. Check both stores on an isolated copy before changing versions.

## Qualifying a model

Use `spudd qualify-model --help` for the current options. Choose a profile and a reviewed
synthetic fixture set with known answers. Confirm the state, site and model configuration all
belong to the same installation. Run as the appropriate service account only after reviewing
the destination and cost. A `--report` run gives diagnostic results. It cannot produce a
qualification receipt. For a qualifying run, supply `--qualifications` instead and confirm
that the manager reads the matching receipt. Requalify after inference settings change.

## Model review inside a budget

Start with no review budget. A positive `[review] max_per_hour` allows calls within that
budget. Choose `mode = "advice"` to keep the result advisory. Keep the normal permit check
and verify permit freshness before enabling a profile. Configure the calling service's
model inputs and egress separately. The default unit cannot contact an IP endpoint,
including one on host loopback. Do not remove isolation for an initial evaluation.
Review [the three lines](../../../docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md) and
[network boundaries](../../../docs/public/CONFIGURATION.md#console-bridges-and-egress)
first. Return the budget to zero and restart with the previous configuration to stop calls.
