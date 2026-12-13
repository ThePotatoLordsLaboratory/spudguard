"""Run: python3 -I generate_collector.py PRIVATE_PUBLISHER_DIRECTORY > collector.json

Offline oracle for the storage-server collector (spud_feeds::collect). It runs the earlier
older collector store (truenas_store_v6: windows, splitting, occurrence numbering, place, counters)
and the older publisher's event reconstruction (nas_publish_v7.pending -> nas_events.project) on
made-up audit rows served by an in-memory fake client, and records exactly what the older pair
hands on: the canonical event bytes (and so the event ids), the places, the gaps and the counters.

Only site bindings are substituted, never behaviour: the endpoint lists of truenas_store_v6 and
nas_events become store-a and store-b. Nothing connects anywhere; no credential is read; no
source record is used. Every row is written below or drawn from a seeded generator.

The fake client answers like the server's audit.query: rows of one service with
start <= message_timestamp < end, ordered by (message_timestamp, audit_id), at most `limit`.
Rows with the same key keep the order they were added (a stable sort); the Rust side does the same.
"""
import copy
import json
import os
from pathlib import Path
import random
import sys
import tempfile

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import nas_events  # noqa: E402
import nas_publish_v7  # noqa: E402
import truenas_store_v6 as store_module  # noqa: E402

ENDPOINTS = ('store-a', 'store-b')
store_module.ENDPOINTS = ENDPOINTS
nas_events.ENDPOINTS = ENDPOINTS
SERVICES = store_module.SERVICES
canonical = store_module.canonical


class FakeClient:
    def __init__(self, rows):
        self.rows = rows  # service -> list of rows, in the order they were added
        self.queries = 0

    def query(self, service, start, end, limit=200):
        self.queries += 1
        rows = [r for r in self.rows.get(service, []) if start <= r['message_timestamp'] < end]
        rows.sort(key=lambda r: (r['message_timestamp'], r['audit_id'] or ''))
        return copy.deepcopy(rows[:limit])


def row(ts, event, success, service, audit_id):
    return {'audit_id': audit_id, 'message_timestamp': ts, 'event': event, 'success': success, 'service': service}


def run(name, steps, budget=12):
    """steps: ('add', endpoint, [rows]) or ('poll', now)."""
    server = {e: {s: [] for s in SERVICES} for e in ENDPOINTS}
    out = {'name': name, 'budget': budget, 'steps': []}
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o700)
        store = store_module.Store(Path(d) / 'audit.sqlite')
        nas_publish_v7.initialize(store)
        for step in steps:
            if step[0] == 'add':
                _, endpoint, rows = step
                for r in rows:
                    server[endpoint][r['service']].append(r)
                out['steps'].append({'add': {'endpoint': endpoint, 'rows': rows}})
                continue
            _, now = step
            results = {}
            for endpoint in ENDPOINTS:
                left = [budget]
                client = FakeClient(server[endpoint])
                results[endpoint] = {}
                try:
                    for service in SERVICES:
                        r = store.collect(client, endpoint, service, now, left)
                        results[endpoint][service] = r
                except store_module.AuditError as error:
                    results[endpoint] = {'error': str(error)}
                    with store.db:
                        store.count('poll_errors')
            events = []
            while True:
                items = nas_publish_v7.pending(store)
                if not items:
                    break
                for ident, event in items:
                    events.append(canonical(event))
                    with store.db:
                        store.db.execute('UPDATE events SET admitted=1 WHERE id=?', (ident,))
            health = store.health(now)
            gaps = [{'endpoint': e, 'service': s, 'start': a, 'end': b, 'reason': r}
                    for e, s, a, b, r in store.db.execute(
                        'SELECT endpoint,service,start,end,reason FROM gaps ORDER BY endpoint,service,start')]
            out['steps'].append({'poll': now, 'results': results, 'events': events,
                                 'counters': health['counters'], 'records': health['records'],
                                 'cursors': [{k: c[k] for k in ('endpoint', 'service', 'cursor', 'initial_collection_start', 'updated')}
                                             for c in health['cursors']],
                                 'gaps': gaps})
        store.close()
    return out


T = 1_800_000_000
scenarios = []

# 1. A first poll from nothing, a second that continues (with a late row in the overlap and one more
#    copy of identical rows), a third with nothing new, and a row older than the overlap that is
#    never recovered. Two servers; the same metadata on both gives different ids.
a1 = [
    row(T - 71, 'AUTHENTICATION', False, 'SYSTEM', '0a-01'),   # before the first window: never read
    row(T - 70, 'AUTHENTICATION', True, 'SYSTEM', '0a-02'),    # kept, not an event
    row(T - 60, 'AUTHENTICATION', False, 'SYSTEM', '0a-03'),   # failure: an event
    row(T - 50, 'ESCALATION', True, 'SYSTEM', '0a-04'),        # escalation: an event
    row(T - 40, 'AUTHENTICATION', False, 'SYSTEM', None),      # three identical rows, no id
    row(T - 40, 'AUTHENTICATION', False, 'SYSTEM', None),
    row(T - 40, 'AUTHENTICATION', False, 'SYSTEM', None),
    row(T - 30, 'LOGOUT', True, 'SYSTEM', '0B-05'),            # two identical successes
    row(T - 30, 'LOGOUT', True, 'SYSTEM', '0B-05'),
    row(T - 10, 'AUTHENTICATION', False, 'SYSTEM', '0a-06'),   # now - 10: not yet closed
    row(T - 65, 'ACCEPT', True, 'SUDO', '0c-01'),
    row(T - 64, 'REJECT', False, 'SUDO', '0c-02'),
    row(T - 20, 'REJECT', False, 'SUDO', '0c-03'),
    row(T - 20, 'REJECT', False, 'SUDO', '0c-03'),
    row(T - 15, 'ESCALATION', True, 'SUDO', '0c-04'),          # SUDO escalation: not an event
]
b1 = [
    row(T - 60, 'AUTHENTICATION', False, 'SYSTEM', '0a-03'),   # same metadata as store-a's
    row(T - 55, 'ACCEPT', True, 'SUDO', None),
]
a2 = [
    row(T - 30, 'AUTHENTICATION', False, 'SYSTEM', '0d-01'),   # late, inside the overlap
    row(T - 40, 'AUTHENTICATION', False, 'SYSTEM', None),      # a fourth identical copy
    row(T + 5, 'ESCALATION', True, 'SYSTEM', '0d-02'),
    row(T + 49, 'AUTHENTICATION', False, 'SYSTEM', '0d-03'),
    row(T + 50, 'AUTHENTICATION', False, 'SYSTEM', '0d-04'),   # now - 10 at the second poll
    row(T + 30, 'REJECT', False, 'SUDO', '0d-05'),
]
a3 = [row(T - 75, 'AUTHENTICATION', False, 'SYSTEM', '0e-01')]  # older than where collection started
scenarios.append(run('first, continue, repeat, late rows', [
    ('add', 'store-a', a1), ('add', 'store-b', b1), ('poll', T),
    ('add', 'store-a', a2), ('poll', T + 60),
    ('add', 'store-a', a3), ('poll', T + 120),
    ('poll', T + 180),
]))

# 2. A saturated window that is split, and a saturated second that becomes a gap.
rng = random.Random(20261112)
sat = []
for i in range(150):
    sat.append(row(T - 61, rng.choice(['AUTHENTICATION', 'ESCALATION', 'LOGOUT']), rng.random() < 0.3, 'SYSTEM', '1%03x' % i))
for i in range(120):
    sat.append(row(T - 33, 'AUTHENTICATION', rng.random() < 0.5, 'SYSTEM', '2%03x' % i))
for i in range(205):
    sat.append(row(T - 20, 'AUTHENTICATION', i % 10 != 0, 'SYSTEM', '3%03x' % i))
for i in range(30):
    sat.append(row(T - 45, 'REJECT', i % 3 == 0, 'SUDO', '4%03x' % i))
scenarios.append(run('saturated window and saturated second', [('add', 'store-a', sat), ('poll', T), ('poll', T + 60)], budget=32))

# 3. Identical rows in large numbers, seeded mixtures of every field.
mix = []
for i in range(180):
    ts = T - 70 + rng.randrange(60)
    service = rng.choice(SERVICES)
    event = rng.choice(['AUTHENTICATION', 'ESCALATION', 'ACCEPT', 'REJECT', 'a.b:c-d_e'])
    audit_id = rng.choice([None, '%x' % rng.randrange(8), 'ABCDEF-01', '0' * 64])
    mix.append(row(ts, event, rng.random() < 0.5, service, audit_id))
    if rng.random() < 0.2:
        mix.append(copy.deepcopy(mix[-1]))
scenarios.append(run('seeded mixture', [('add', 'store-a', mix), ('add', 'store-b', mix[:40]), ('poll', T), ('poll', T + 60)]))

# 4. A clock that goes backwards is refused, and collection then continues.
scenarios.append(run('clock backwards', [
    ('add', 'store-a', a1), ('poll', T), ('poll', T - 30), ('add', 'store-a', a2), ('poll', T + 60),
]))

json.dump({'python': sys.version.split()[0], 'endpoints': ENDPOINTS, 'scenarios': scenarios},
          sys.stdout, indent=1, sort_keys=True, ensure_ascii=True)
sys.stdout.write('\n')
