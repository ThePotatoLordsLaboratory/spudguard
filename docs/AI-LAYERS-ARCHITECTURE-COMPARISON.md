# How the three review lines differ

SpudGuard 1.0.0 can detect and record cases with no model. The diagram shows the available
review roles. A case does not automatically travel through all three.

![Guard, evidence review and independent advisory review](assets/ai-defense-layers.svg)

| Role | Inputs and result | Limits |
|---|---|---|
| Line 1 · screening | An optional deterministic Rust guard runs before a configured front model. Doubt or serious signals can route a case to Line 2. | The guard can withhold a model call. It cannot clear or close a case. Core detection is separate. |
| Line 2 · investigation | A budgeted reviewer sees selected evidence and returns a structured answer with citations. | Validate the contract and cited evidence. An unavailable or rejected answer cannot authorize anything. |
| Line 3 · review | A reviewer can challenge a proposed class. The external agent option has a signed connectivity probe and a bounded advisory webhook format. | A webhook answer cannot supply a required second model vote. A probe does not send a case. Automatic forwarding is not established. |

## Shadow evaluation and the response boundary

For the optional hybrid guard and scenario experiment, the launch rule is conservative.
Everything is off by default, and nothing is qualified. The manager can construct a checklist
and critic request in the scenario path. For that specific playbook model, the manager asks none, and records `not_asked`.
That status is separate from ordinary model review. An uploaded pack cannot relax the compiled floor.

Built: `BreakerGate` is wired into `spud-execd` as an opt-in gate, off by default and not qualified for production.
It limits new starts. Recovery must remain possible when a breaker is open. A model has no signing key,
approval role or execution authority. Stage A3 hardware approval and Stage A4 isolated drills remain open.

## What a provider entry means

The [catalogue](../rust/crates/spud-ai/src/provider_catalog.rs) has 38 entries. Authentication
depends on the provider. A local server may need only a URL. Some remote providers use an API key,
a service account or a team selection. Seven entries describe account sign-in. OpenAI API keys
and ChatGPT accounts have different setup paths.

The clean-room [OAuth implementation](../rust/crates/spud-ai/src/oauth.rs) supports device
authorization and authorization code with PKCE. Use the operator’s registered client ID
where required. No third-party client secret ships with the application. The live console
offers device flow only. The expanded picker and browser return or paste-code UI need verification.

[Connection checks](../rust/crates/spud-ai/src/inference/http/provider_verify.rs) include
provider-specific verification, model discovery, a five-minute connection-scoped cache and Vercel
teams. Some providers can be verified only by a first call. Rebuild the connection on changes to
the account, team, endpoint or key. Treat stale results as stale. The library can limit reasoning effort to
the capabilities of the chosen model. A verified credential proves neither model quality nor
authorization to send real evidence.

## Before enabling remote review

1. Start with detection alone. If review helps, try a local model with a small budget.
2. Examine the exact fields that can leave your system. The external agent contract allows bounded summaries. Secret checks cannot guarantee anonymity.
3. Configure only the required [service and console permissions](public/CONFIGURATION.md). Keep outbound requests off during a local-only trial.
4. Check refusal and timeout handling on synthetic cases. Inspect results in the brief. Leave containment disabled.

See [scenario playbooks](SCENARIO-ACTION-PLAYBOOKS.md) and [verdict v2](VERDICT-CONTRACT-V2.md), for sites that select version 2 (the default is v1).
