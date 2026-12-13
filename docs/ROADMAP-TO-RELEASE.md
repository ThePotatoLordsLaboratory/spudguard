# Roadmap to release

The thirty steps that led to SpudGuard 1.0.0, and where each one stands in it. For every part and
its state, see [System state](SYSTEM-STATE.md).

| Word | Means |
|---|---|
| **Shipped** | Implemented in the 1.0.0 source. This does not certify a deployed system. |
| **Opt-in** | In 1.0.0, off until you turn it on, and not qualified. |
| **Yours** | Requires explicit verification or a release decision. |
| **Later** | Not in 1.0.0, or not finished. |

Three rules held throughout:

- **Honest status.** Code that exists, code that runs and code that is qualified are three different things.
- **Small sensors.** The target is at most 32,000,000 bytes of combined resident memory and half a
  CPU core on average.
- **Nothing acts untested.** No automatic containment without signed approvals and drills on
  disposable machines.

## Phase 1: a steady core

| # | Step | In 1.0.0 |
|---|---|---|
| 1 | One-way store upgrades, with a way back | **Yours.** Back up both stores and rehearse [the way back](SYSTEM-STATE.md#before-you-upgrade-or-roll-back). |
| 2 | Complete daily network summaries on busy networks | **Shipped.** `max_keys_per_slot` sets how much detail is kept. |
| 3 | One build for the manager and the console | **Shipped.** Both use `spudd`. New operator tools have separate permissions. |
| 4 | Tighter rules on what a model may cite as proof | **Shipped.** Background context is not offered as proof. Check your own model before you trust it. |
| 5 | Every sensor on one release, with a measured fit | **Yours.** Measure memory and CPU on each machine. |
| 6 | A backup of the gateway's own store | **Yours.** The daily backup does not cover it. |

## Phase 2: notifications and opt-in features

| # | Step | In 1.0.0 |
|---|---|---|
| 7 | Phone notifications, with proof of receipt | **Shipped** through ntfy. Proof of receipt comes **later**: the probe is built, and nothing calls it. |
| 8 | A practice notification looks different from a delivered one | **Shipped.** |
| 9 | Console reports on a schedule | **Opt-in.** Timers refresh three. Readiness and recovery stay manual, by design. |
| 10 | New offline intelligence, keeping the last good copy | **Opt-in.** Taken up without a restart. A program that writes it comes **later**. |
| 11 | The daily threat brief in a chat | **Later.** |
| 12 | Each machine compared with what its owner declared | **Later.** Posture packs are accepted and listed, but the manager does not read them yet. |
| 13 | Extra detection layers | **Opt-in.** Turn them on one at a time. |

## Phase 3: AI layers, playbooks and containment

| # | Step | In 1.0.0 |
|---|---|---|
| 14 | Rules ahead of the first model | **Opt-in.** A trained classifier comes **later**. |
| 15 | [Scenario playbooks](SCENARIO-ACTION-PLAYBOOKS.md) and a critic model | **Opt-in**, in shadow only. No model is given to the critic yet. |
| 16 | A circuit breaker on containment, and crash recovery | The breaker is **opt-in**. Crash recovery is **shipped**, with tests. |
| 17 | Approvals signed by a hardware key (Stage A3) | **Yours.** Built, and not qualified until you do it. |
| 18 | Containment drills on disposable machines (Stage A4) | **Yours.** Built, and not qualified until you do it. |
| 19 | Security and reliability reviews of the code | **Shipped**, by the project itself. An independent audit comes **later**. |

## Phase 4: soak, packaging and chaos

| # | Step | In 1.0.0 |
|---|---|---|
| 20 | Seven days of everything, within the limits | **Yours.** 1.0.0 claims no result. |
| 21 | Device profiles, network ownership and sweep days in the daily summary | **Opt-in.** |
| 22 | Builds for x86-64 and ARM64, example settings and signed checksums | **Yours.** Verify both release bundles. |
| 23 | A short way from clone to demo to a first machine | **Shipped.** See [Getting started](public/GETTING-STARTED.md). |
| 24 | Trying to break it | **Shipped** as tests: hostile input, clock jumps, full disks and killed processes. |

## Phase 5: public release

| # | Step | In 1.0.0 |
|---|---|---|
| 25 | Public documentation | **Shipped.** |
| 26 | Licences, provenance and dependencies checked | **Yours.** Review current advisories, source pins and binary notices. |
| 27 | A clean repository, with no private data or history | **Yours.** Recheck the final export and its history. |
| 28 | Continuous integration and community templates | **Shipped.** |
| 29 | Someone else's check on a clean machine | **Later.** Obtain an independent clean-install result. |
| 30 | Publish 1.0.0 | **Yours.** Requires a signed release and maintainer approval. |

## Integration checks

The black-box CLI, device authorization, account catalogue, optional admin controls and operator
forms are in the source. The Black & Ivory display selector, sensor resource readings, resource-plan editing
and the off-by-default quiet-day trigger are wired. Verify the brief receipt, custom pack use,
provider picker and pending-draft views before marking any of those integrations ready. Check both the disabled and enabled configurations.

## After 1.0.0

- **Yours to qualify:** Stages A3 and A4, on
  [your own hardware](public/GETTING-STARTED.md#6-approvals-and-containment). Until then, carry out
  every proposed action by hand.
- **Still to come:** an independent security audit, [phone passkeys](public/PASSKEY-SETUP.md) (a
  preview only today), a manager that reads posture packs, proof that a message reached your phone,
  qualification of the two held Stage A4 actions, `exact_undo_fix` and `collect_evidence`, and
  the native Windows and macOS sensors in [Upcoming updates](UPCOMING-UPDATES.md).
