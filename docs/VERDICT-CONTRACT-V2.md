# Verdict contract version 2

**For sites that select version 2. The default is v1.** The contract version is separate from the
SpudGuard product version. In SpudGuard 1.0.0 the default verdict is v1. To request v2 set `verdict_version = 2`
under `[review]`. This changes what is asked and recorded. It grants no authority.
A provider connection check says nothing about contract support.

## What changes

A model's verdict today says what the activity is, how sure the model is, whether it
abstains, which evidence it cites, its doubts and a summary. That is version 1. It stays
valid and means the same.

Version 2 adds two required members and one constant:

| Member | Values | Meaning |
|---|---|---|
| `contract_version` | always `2` | The answer states its version. |
| `rule_assessment` | `consistent`, `inconsistent`, `not_assessed` | Does the evidence show what the rule says it shows? |
| `proposed_action` | `none`, or one of `block_address`, `restrict_guest`, `isolate_guest`, `collect_evidence`, `exact_undo_fix` | Which kind of response fits. Nothing else: no target, no time, no text. |

The request states its version too. A version 2 review request has
`schema: "spudguard.offline-review.v2"`. Over the gate it asks for the contract
`verdict_v2`. A version 1 request is exactly what it was.

The response rules use `ActionClass`. The wire contract uses `ActionClassCode`.
`collect_evidence` and `exact_undo_fix` are reserved classes. Stage A4 remains on HOLD. Offline library helpers require the applicable verified lease or Q2 hold and fresh owner hardware approval. No shipped program registers them. Autonomous enforcement remains disabled.

### Valid combinations

`none` is always valid. A class is valid only with `disposition: suspicious` and
`abstain: false`. Everything else with a class is refused (`verdict_proposal_inconsistent`).
Version 1's own rule still applies: `abstain: true` needs `insufficient_evidence`.

| Disposition | Abstains | `none` | a class |
|---|---|---|---|
| `expected_activity` | no | valid | refused |
| `needs_review` | no | valid | refused |
| `suspicious` | no | valid | **valid** |
| `insufficient_evidence` | no | valid | refused |
| `insufficient_evidence` | yes | valid | refused |
| any other | yes | refused (version 1 rule) | refused |

Confidence is not part of this rule. The response rules already need high confidence before a
proposal counts towards acting.

### What the readers give

For the manager, from a validated verdict (`spud_ai::verdict_v2::disagrees_with_rule`,
`proposes`) or from the stored result (`disagrees_with_rule_stored`, `proposes_stored`):

| Verdict | "Disagrees with the rule" | "Proposes" |
|---|---|---|
| version 1 | not supplied | not supplied |
| version 2, `consistent` | **no** (the only way to get "no") | the class, or nothing |
| version 2, `inconsistent` | yes | the class, or nothing |
| version 2, `not_assessed` | not supplied | the class, or nothing |
| anything unreadable or of an unknown version | not supplied | not supplied |

"Not supplied" never helps a case close. A proposal is only an input: the response rules
still decide whether it counts (the model's role and confidence, that it saw the current
evidence, and a second model agreeing).

## Compatibility and fallback

The [review configuration](../rust/crates/spudd/src/live_review.rs) permits evidence v2
only with verdict v2. Instruction v2 also requires evidence v2. For a separate model gate,
verify both request shapes using synthetic examples before moving a caller to v2.
Keep the prior compatible configuration for rollback.

**An old service.** A gate that does not know `verdict_v2` refuses it before any model is asked
(`inference_contract_unsupported`). The reviewer counts it as `contract_unsupported`; it keeps its
place in the budget and counts as a failure in a row. After three such refusals in a row the
reviewer asks in version 1 for the rest of the UTC day (kept in `manager_review_contract`, so a
restart does not undo it), and says so in health (`review.verdict_version`: `asked`, `now`,
`fallback_today`) and in the brief. The next day it asks in version 2 again. A case is asked
about at most once, in one version: a refused case is never asked again in the other version. An
HTTP service has no contracts: if it answers a version 2 request with a version 1 answer, that is
an invalid answer (`unexpected_fields`), not a refusal, and does not lead to the fallback.

## Reading the result

The manager records the requested version, assessment and proposed class. Inspect review health
for the active version and fallback counters. `use_rule_assessment` and `use_proposals` must
remain false. Configuration validation rejects either set to true. A suggestion cannot satisfy
the [approval and qualification requirements](SYSTEM-STATE.md#not-qualified-or-preview-only).

The [external advisory contract](AI-LAYERS-ARCHITECTURE-COMPARISON.md) is separate.
Its answer cannot supply a second vote or execute a proposed class.
