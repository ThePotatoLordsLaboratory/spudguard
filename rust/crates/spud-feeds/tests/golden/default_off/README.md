# Default-off byte baseline

The files came from an isolated `git archive HEAD rust` of
`61be1c82eeb8ac85a7ae7a3b65c6b1451dd920a3`. Two temporary tests in that
export ran the old fetcher and service and copied their output files as
written, with both device settings absent.

- The fetcher used the loopback controller and fake SSH exporter fixtures.
  The empty `store-seed.json` came from the old store writer with its random
  epoch set to `0123456789abcdef0123456789abcdef` before either run.
  Polls at 2026-01-01 00:00:00 and 00:01:00 UTC returned the same controller
  client at `192.0.2.21`. DNS rows 1 and 2 were dated 23:59:50 on December
  31 and 00:00:30 on January 1, respectively. The second row falls between
  the polls and receives a bracketed inventory claim. `dns.jsonl` holds both
  outputs. `inventory.json`, `store.json` and `status.json` are the final
  files after the second poll.
- The service processed one recorded class-403 CEF event at 2026-01-01
  00:00:00 UTC from `192.0.2.10`, with `192.0.2.1` as the client address.
  The generator passed the running service's health record to the old
  writer with fixed start and write times (1767225600 and 1767225601), PID
  (7) and recorded input path (`/in/unifi.rec`). The writer published
  `receiver-health.json` and `health.json`. The service wrote `unifi.jsonl`
  while processing the event.

Each regression test compares every byte of the corresponding output files.
Preserve the original newlines and the absence of a trailing newline on the
JSON files.
