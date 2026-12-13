"""Offline oracle, fixtures only. Run with /usr/bin/python3 -I; never live input.

usage: shadow_oracle.py PYTHON_BASELINE_DIR [PRIVATE_RENAME.json]   (read-only legacy Python modules)

Fixture identities are documentation-only: the collector label is the example site's and
real device names in the baseline fixture are renamed before the Python code classifies them.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile

SOURCE = Path(sys.argv[1]).resolve()
# Optional private {real device name: example name} map, so the committed fixture carries no real names.
RENAME = json.loads(Path(sys.argv[2]).read_text()) if len(sys.argv) > 2 else {}
DEST = Path(__file__).resolve().parent / 'fixtures/shadow'
sys.path.insert(0, str(SOURCE))
import intake
import collector
import routine_sessions
import admin_sessions
import package_context

lab = json.loads((SOURCE / 'fixtures/lab.json').read_text())
records = []
for i, e in enumerate(lab['events']):
    records.append({'timestamp': e['time'], 'agent': {'id': '999', 'name': RENAME.get(e['device_id'], e['device_id'])},
                    'rule': {'id': str(900000+i), 'level': {'low':3,'medium':7,'high':10,'critical':13}[e['severity']], 'description': e['kind'], 'groups': []},
                    'decoder': {'name':'shadow-fixture'}, 'full_log':e['message'], 'location':'fixture'})
# A duplicate proves source-digest occurrence accounting; an exact package binding proves retention.
records.append(records[0])
records.append({'timestamp':1800000200,'agent':{'id':'999','name':'fixture'},'rule':{'id':'550','level':7,'description':'fixture modified','groups':[]},'syscheck':{'path':'/etc/example.conf','event':'modified'},'location':'syscheck','decoder':{'name':'fim'}})
# Existing own routine regression fixture constructor (fixed synthetic arguments).
# Unrecognized production rule IDs deliberately remain visible parity differences.
records.append({'timestamp':1800000210,'agent':{'id':'999','name':'fixture'},'rule':{'id':'2902','level':5,'description':'package installed','groups':['dpkg']},'location':'/var/log/dpkg.log'})
collector_id = 'collector.example.test'
for module in (collector, routine_sessions, admin_sessions, package_context, intake):
    if hasattr(module, 'COLLECTOR'):
        module.COLLECTOR = collector_id
sessions, admin = {}, {}
expected=[]
with tempfile.TemporaryDirectory() as temp:
    queue = intake.WorkQueue(Path(temp)/'queue.sqlite', max_events=1000)
    for record in records:
        event = collector.normalize_verified_record(record, collector_id)
        routine = (collector.routine_integration_session(record, collector_id)
                   or routine_sessions.classify(record, collector_id,event['observed_at'],sessions)
                   or admin_sessions.classify(record,collector_id,event['observed_at'],admin)
                   or package_context.classify(record,collector_id)
                   or routine_sessions.classify_audit(record,collector_id) is not None)
        ack = {'accepted':0} if routine else queue.enqueue_many([event],now=1800000300)
        expected.append(dict(source_digest=event['source_digest'],admission='routine' if routine else 'accepted' if ack['accepted'] else 'duplicate',case_created=bool(ack['accepted']),routine_retained=bool(routine),severity=event['detector_severity'],rule_severity=event['detector_severity'],rule_ids=[str(record['rule']['id'])]))
    queue.db.close()
DEST.mkdir(parents=True,exist_ok=True)
(DEST/'alerts.json').write_text(''.join(json.dumps(r)+'\n' for r in records))
(DEST/'python.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in expected))
(DEST/'sources.json').write_text(json.dumps({str(p.relative_to(SOURCE)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [SOURCE/'fixtures/lab.json',*[SOURCE/n for n in ('intake.py','collector.py','routine_sessions.py','admin_sessions.py','package_context.py','defense.py','notifications.py')]]},indent=2)+'\n')
print('oracle_events',len(expected))
