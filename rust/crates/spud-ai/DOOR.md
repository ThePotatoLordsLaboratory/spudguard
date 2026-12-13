# The harness door: contract for a loop driver

*Library: `spud-ai`, module `door` (`src/door.rs`, `src/door/`).*

## What this is

An outside loop driver drives a big model against SpudGuard through a narrow door on the
manager. The driver asks for a case, looks up the case's evidence, hands in a verdict and
the class it proposes, reads what the action step answered, and closes.

Everything is **trial**:

- The door performs nothing. It holds no power.
- Every answer of the driver or its model is data.
- The manager enforces every bound. The driver cannot change a bound, a setting or a mode.
- Every reply says `"mode": "trial"` and `"performs_nothing": true`.

What the door is **not**:

- It is not the transport. The socket, the peer check and the frames' reading and writing are
  built in the manager (`spudd`), not here.
- It is not the manager's side. Settings, the session and call tables, health, the agreement
  code and the action step are the manager's. The door asks the manager for those through the
  `Embedder` trait and passes the answers back as given.
- It does not choose a target. A target from the driver is only a claim the manager compares
  with the one it builds from its own facts.
- It does not trust names. The driver's name, version and model name are claims. They are
  recorded and never used for a decision.

The manager records the driver's model name as a claim (`loop:<model_claimed>`). For a class
that needs two different models, it cannot tell from a claim that the driver's model differs
from line 2's. So for such a class it records `driver_claimed_not_checked` and never a
would-act, until the origin of an answer can be proven.

This module has no input or output of its own: no socket, no file, no clock, no thread, no
store, no model call. The time comes in as an argument.

## Messages

Each message is one JSON object, canonical JSON version 2: integers only (no fractions, no
exponents), nesting at most 16 deep, sorted keys, no spaces. The transport carries one message
in one frame (a 4-byte big-endian length, then the bytes).

Every request has `"schema": "spudguard.door.v1"` and `"call"`. Every call after `next_case`
also has `"session"` (the id `next_case` gave) and `"seq"`: 1 for the first call after
`next_case`, then one more for each call.

Every reply has `"schema": "spudguard.door.v1"`, `"mode": "trial"`, `"performs_nothing": true`,
and either `"ok": {...}` or `"refused": "<code>"` (sometimes with `"detail": "<code>"`). A
reply to a request that could be read also has `"call"`, and for a session call `"session"`
and `"seq"`.

One connection may carry many frames, one after the other: a request, its reply, the next
request. A driver may hold one connection for a whole session. Each reply answers the request
before it; the door handles one request at a time.

Parsing is strict. An unknown member, a missing member, a duplicate key, a number that is not
finite, a float, text over its bound and a message over its frame bound are each refused with
a fixed code. Text is refused when it is too long, never cut.

Free text from the driver exists only in the members whose names end in `_untrusted`.
Results of a look-up go out under `untrusted_result`. Treat both as data.

### Sizes

| What | Bound |
|---|---|
| A request | 65,536 bytes |
| A reply | 262,144 bytes |
| A label (`driver`, `driver_version`, `model_claimed`) | 1 to 64 of `A-Z a-z 0-9 . _ : / @ + -` |
| A code (`tool`, `class`, `undo`) | 1 to 64 of `a-z 0-9 _ . : -` |
| `device_id` | 1 to 128 of `A-Z a-z 0-9 _ . : -` |
| `target` | 1 to 64 of `A-Z a-z 0-9 . : / _ -` |
| `session` | 8 to 64 of `A-Z a-z 0-9 _ -` |
| `proposal_id` | 1 to 64 of `A-Z a-z 0-9 _ -` |
| `fingerprint` | 64 lower-case hex digits |
| `statement_untrusted` | at most 400 characters |
| `uncertainty_untrusted` | at most 8 lines, each at most 200 characters |

## The calls

| Call | Request members | `ok` members |
|---|---|---|
| `hello` | `driver`, `driver_version`, `model_claimed` | `door_version` (1), `bounds`, `catalogue` (the five class codes), `tools` |
| `next_case` | none | `none: true`, `retry_after_s`; **or** `session`, `case_id`, `seed_event_id`, `fingerprint`, `document`, `classes_on_table`, `tools`, `deadline_ms`, `next_seq` (1), `bounds` |
| `look` | `tool`, `args: {device_id}` | `tool`, `answer` (`served` or `not_available`), `untrusted_result` (when served), `delivered`, `dropped`, `looks_left`, `calls_left` |
| `propose` | `verdict`, `fingerprint`, `class`, `undo`, `target` (optional) | `proposal_id` |
| `read_back` | `proposal_id` | `proposal_id`, `class`, `decision`, `reasons`, `agreement`, `plan` (optional: `lease_s`, `undo`), `executor`, `undone` (once an undo was answered) |
| `request_undo` | `proposal_id` | `proposal_id`, `undo` (`would_undo`; or `undone` with `verified`) |
| `close` | `verdict` and `fingerprint` (see below), `statement_untrusted` (optional), `uncertainty_untrusted` (optional) | `closed: true`, `record_seq` |
| `give_up` | `reason`: `model_unavailable`, `model_invalid`, `driver_fault` or `no_decision` | `closed: true` |

**`next_case`** hands out one waiting case. `document` is the stored evidence version 2
document, exactly as the second line saw it. It is already cleaned and masked.
`deadline_ms` is the wall deadline in milliseconds since the epoch.

**`look`** answers the four tool names the investigator has, only from that document:

- `get_asset` gives the document's `machine` member;
- `related_events` gives its `items` (at most 20);
- `artifact_evidence` and `reference_knowledge` answer `not_available`.

`device_id` must be the session's own machine (the `device_id` of the document's items).
Nothing of the older version 1 projection is ever served: it is not masked.

**`propose`** hands in a verdict (verdict contract version 2) and the class it proposes:

- `fingerprint` must be the session document's (`fingerprint_mismatch`).
- The verdict goes through the existing check of a reviewer's answer against the document
  (citations of the document's ids only, the seed cited). A failure is `verdict_invalid`, with
  the check's own code in `detail`.
- `class` must be one of the verdict contract's proposal codes (`unknown_class`), not `none`
  (`class_none`), and equal to the verdict's own `proposed_action` (`class_mismatch`).
- `target` and `undo` are claims. The manager compares them with what it builds itself
  (`target_mismatch`, `undo_mismatch`). A driver's target never becomes the target.

The manager then runs its action step in trial and keeps the answer. `read_back` gives it:

- `decision`: `would_act`, `would_act_after_wait`, `no_action`, `card`, `not_decided`,
  `not_proposed` or `refused_live`;
- `executor`: `{"performed": false, "verified": "not_performed"}`. Only a drill double in a
  test deployment can make it `{"performed": true, "by": "drill_double", "verified": ...}`.

**`request_undo`** is allowed once, and only after `would_act`.

### Undo codes

A proposal carries the class's own undo code in `undo`:

| Class | `undo` |
|---|---|
| `block_address` | `kernel_timeout` (the block ends by itself) |
| `restrict_guest` | `lease_ends` |
| `isolate_guest` | `lease_ends` |
| `collect_evidence` | `nothing_to_undo` (read-only) |
| `exact_undo_fix` | `exact_undo` |

The manager decides which class has which code, and the manager checks it: another code is
refused `undo_mismatch`. This library only names the set (`UndoCode`). It does not check the
code against the class, and an unknown code still reaches the manager as a claim.

**`close`** needs `verdict` and `fingerprint` when nothing was proposed (that verdict stands
as line 3's answer), and refuses them after a proposal was taken. The statement and the
uncertainty lines are cleaned and masked before they are kept, as the document's own
untrusted values are: a model may repeat what it saw. The driver never gets them back.

## The session

One session, one case. Only one session is live at a time.

```
(none) --next_case--> open --look*--> open
open --propose--> decided --read_back*--> decided --request_undo--> undone --read_back*--> undone
open / decided / undone --close--> closed
open / decided / undone --give_up--> gave_up
any live state --calls bound reached--> refused
any live state --wall deadline or idle limit--> expired
```

| Call | Allowed in |
|---|---|
| `hello` | always |
| `next_case` | when no session is live |
| `look`, `propose` | `open` |
| `read_back` | `decided`, `undone` |
| `request_undo` | `decided` (and only after `would_act`) |
| `close`, `give_up` | `open`, `decided`, `undone` |

`open`, `decided` and `undone` are live. **`closed`, `gave_up`, `refused` and `expired` end a
session.** After that, every session call is refused with `call_not_allowed_in_<state>`.

A call not allowed in the present state is refused with `call_not_allowed_in_<state>`, and the
refusal is counted. A second `next_case` while a session is live is refused with
`session_open`.

### `seq`

- The same `seq` with the same bytes as the last call gives the stored reply again. It is not
  counted again. Only the last call's reply is kept.
- The last `seq` with other bytes: `seq_reuse`.
- A `seq` before the last one: `seq_stale`.
- A `seq` past the next one: `seq_gap`.

A refused `seq` does not move the session on: the next `seq` stays the same. A request that
could not be read (a parsing refusal) does not move it either, so the driver can send a fixed
request under the same `seq`. Every other reply, a refusal or not, uses its `seq`.

## Bounds

The manager sets these in its settings. Each has a default and a ceiling compiled in. A
setting of zero or over its ceiling is refused when the settings are read. It is never cut to
the ceiling.

| Bound | Default | Ceiling | When reached |
|---|---|---|---|
| Calls per session | 16 | 32 | the next call is refused `call_limit` and the session ends `refused` |
| Look-ups per session | 4 | 8 | the next `look` is refused `look_limit`; the session stays open |
| Proposals per session | 1 | 1 | the next `propose` is refused `proposal_limit` |
| Undo requests per session | 1 | 1 | the next `request_undo` is refused `undo_limit` |
| Wall time per session | 900 s | 3,600 s | the next call is refused `deadline_passed` and the session ends `expired` |
| Idle time between calls | 300 s | 300 s | the next call is refused `idle_limit` and the session ends `expired` |
| Request size | 65,536 bytes | fixed | `frame_too_large` |
| Reply size | 262,144 bytes | fixed | `reply_too_large` |

Counting:

- Calls count every request that names the live session, except a replay.
- A look-up counts when it reaches the look-up itself: also one refused for another machine
  or an unknown tool.
- A proposal counts when it reaches the checks: also one the checks refuse.
- The time limits hold at their exact value and are passed one millisecond after. The
  manager's timer ends a session that went quiet; the next call then gets the state's refusal.

## Refusal codes

Reading the request:

| Code | Meaning |
|---|---|
| `frame_too_large` | the request is over 65,536 bytes |
| `bad_json` | not JSON, not UTF-8, trailing data, an integer out of range |
| `duplicate_key` | a key appears twice in one object |
| `not_finite` | `NaN`, `Infinity` or a number that overflows |
| `float_not_allowed` | a number with a fraction or an exponent |
| `too_deep` | nested deeper than 16 |
| `over_budget` | too many members or elements in one container |
| `schema_missing` | no `schema` |
| `wrong_schema` | `schema` is not `spudguard.door.v1` |
| `unknown_call` | `call` is not one of the eight |
| `missing_member` | a required member is missing |
| `unknown_member` | a member the call does not have |
| `bad_type` | a member of the wrong type |
| `text_too_long` | text over its bound |
| `bad_value` | a value outside its form or list (also `seq` 0) |
| `too_many_items` | more than 8 uncertainty lines |

The session:

| Code | Meaning |
|---|---|
| `no_session` | the door has no session yet |
| `unknown_session` | not the door's session |
| `session_open` | `next_case` while a session is live |
| `seq_reuse`, `seq_stale`, `seq_gap` | see "`seq`" |
| `call_not_allowed_in_open`, `_decided`, `_undone`, `_closed`, `_gave_up`, `_refused`, `_expired` | the call is not allowed in that state |
| `call_limit`, `look_limit`, `proposal_limit`, `undo_limit` | a bound is reached |
| `deadline_passed`, `idle_limit` | the clock ended the session |

The calls:

| Code | Meaning |
|---|---|
| `tool_not_allowed` | `look` with a tool that is not one of the four |
| `outside_incident_scope` | `look` for another machine |
| `verdict_invalid` | the verdict fails the reviewer-answer check; `detail` has its code |
| `fingerprint_mismatch` | the fingerprint is not the session document's |
| `unknown_class` | `class` is not a proposal code |
| `class_none` | `class` is `none` (close with the verdict instead) |
| `class_mismatch` | `class` is not the verdict's `proposed_action` |
| `verdict_required` | `close` with nothing proposed and no verdict |
| `verdict_already_given` | `close` with a verdict after a proposal |
| `unknown_proposal` | not the session's proposal |
| `undo_without_would_act` | the action step did not answer `would_act` |

From the manager:

| Code | Meaning |
|---|---|
| `target_mismatch` | the driver's target is not the one the manager built |
| `undo_mismatch` | the undo is not the class's own |
| `class_not_on_table` | the class is not on the table for this case |
| `embedder_unavailable` | the manager cannot answer now |
| `embedder_fault` | the manager answered something the door cannot use |
| `reply_too_large` | the reply would be over 262,144 bytes |

A refusal never repeats text from the request.

## For the embedding manager

The few things to use (all in `spud_ai::door`):

- `Bounds`, `Bounds::DEFAULT`, `Bounds::CEILING`, `Bounds::check`: the settings' bounds.
- `Door::new(bounds)`: one door; refuses bad bounds.
- `Door::handle(now_ms, request_bytes, &mut embedder) -> Outcome`: answer one request.
  `Outcome.bytes` is the reply to send; `Outcome.call` is the call's row; `Outcome.ended` is
  a session's record, given once.
- `Door::expire(now_ms) -> Option<SessionRecord>`: from a timer.
- `Door::state`, `Door::counters`, `Door::refusals`: for health.
- `Door::claims`: what the driver claimed in its last accepted `hello`, typed and bounded.
  Never parse a request yourself.
- `EvidenceV2::machine_value` and `EvidenceV2::item_values`: the document's `machine` member
  and its items as stored, read-only: exactly what `get_asset` and `related_events` serve.
  The case's machine is the `device_id` of any item.
- `trait Embedder`: `next_case` (give a `CaseOffer`), `propose` (decide on a
  `CheckedProposal`, give a `ProposalAnswer`), `undo` (an `UndoRequest`, give an
  `UndoAnswer`), `close` (record a `Closing`, give a `CloseAnswer`).
- `Request`, `Reply`: the messages, with `parse` and `encode`, for a test driver.

The door makes no ids. The manager gives the session id with each case (it must differ from
the last session's) and the proposal id with each accepted proposal.

## Fixtures

`tests/fixtures/door-contract/` holds one scripted run: each exchange is a pair of files,
`NN-name.request.json` and `NN-name.reply.json`, with the exact bytes. They are made by this
crate's own encoder from made-up data (the test kit's login document). A refusal of a request
that cannot be read (`14-refused-unknown-member`, `15-refused-duplicate-key`) has a request
that the encoder cannot make; it is written by the test by hand.

The test `door::tests::the_contract_fixtures_are_this_encoders_and_read_back` makes the run
again, compares every byte with the files, parses every reply, and refuses a stray file. A
driver in another language can be tested against the same files.

To regenerate them after a deliberate change of the contract:

```sh
SPUD_DOOR_FIXTURES=write cargo test -p spud-ai --locked --lib the_contract_fixtures
```

They also change when the test kit's document or the evidence version 2 builder changes. Keep
them stable: a driver's tests depend on them.
