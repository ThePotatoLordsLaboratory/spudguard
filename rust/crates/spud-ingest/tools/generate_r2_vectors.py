"""Read only the custom current admin_sessions baseline; emit synthetic parity vectors.

usage: generate_r2_vectors.py BASELINE_DIR OUT.json SITE_IDS.json

SITE_IDS.json is a PRIVATE file (never committed) holding the operator's identities:
{"agent_id","agent_name","other_agent_name","account","pwd","command","collector",
 "publish": {"<real value>": "<example.test value>", ...}}
Every string in the emitted vectors is passed through `publish` so the committed
vectors carry only documentation names.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
source = Path(sys.argv[1]) / 'admin_sessions.py'
spec = importlib.util.spec_from_file_location('custom_admin_sessions', source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
ids = json.loads(Path(sys.argv[3]).read_text())
command = ids['command']
pwd, A, N, U = ids['pwd'], ids['agent_id'], ids['agent_name'], ids['account']
base = {'rule': {'id': '5407', 'level': 3}, 'agent': {'id': A, 'name': N},
        'location': 'journald', 'predecoder': {'program_name': 'sudo', 'timestamp': 'Nov 01 14:07:08', 'hostname': N},
        'decoder': {'name': 'sudo'}, 'data': {'srcuser': 'root', 'dstuser': U, 'pwd': pwd, 'command': command},
        'full_log': f'Nov 01 14:07:08 {N} sudo[123]:     root : PWD={pwd} ; USER={U} ; COMMAND={command}'}
cases = []
def add(record, collector=ids['collector']):
    state = {}
    try:
        routine = module.classify(record, collector, 1000, state)
        counter = module.stopgap_counter(record)
        result = {'routine': routine, 'counter': counter, 'state': state}
    except (TypeError, AttributeError, KeyError, ValueError):
        result = {'error': True}
    cases.append({'record': record, 'collector': collector, 'result': result})
add(base)
for branch, key, values in [
    ('rule', 'level', [0, 1, 2, 3, 4, 5, 13, True, None, '3', 3.0]),
    ('rule', 'id', ['5402', '5407', 5407, '5501', '5502', '5403', None]),
    ('agent', 'id', ['008', '002', A, None, [], {}]),
    ('agent', 'name', [ids['other_agent_name'], N, 'other', None]),
    ('decoder', 'name', ['sudo', 'pam', 'sshd', None]),
    ('predecoder', 'hostname', [ids['other_agent_name'], N, None]),
    ('predecoder', 'program_name', ['sudo', 'su', None]),
    ('data', 'srcuser', ['root', U, None]),
    ('data', 'dstuser', ['root', U, None]),
    ('data', 'pwd', ['/tmp', pwd, None]),
    ('data', 'command', [command, command + ' --all', command + ';id', command.replace('status', 'restore'), None])]:
    for value in values:
        record = copy.deepcopy(base)
        record[branch][key] = value
        add(record)
for branch in ['data', 'rule', 'agent', 'predecoder', 'decoder']:
    for value in [None, [], 'invalid']:
        record = copy.deepcopy(base)
        record[branch] = value
        add(record)
for text in [base['full_log'] + '\n', base['full_log'] + ';id', base['full_log'].replace('    root', ' root'), '']:
    record = copy.deepcopy(base)
    record['full_log'] = text
    add(record)
add(base, 'other')
record = copy.deepcopy(base); record['location'] = 'operator-import'; add(record)
def publish(value):
    if isinstance(value, str):
        for real, example in sorted(ids['publish'].items(), key=lambda kv: -len(kv[0])):
            value = value.replace(real, example)
        return value
    if isinstance(value, list):
        return [publish(v) for v in value]
    if isinstance(value, dict):
        return {publish(k): publish(v) for k, v in value.items()}
    return value
Path(sys.argv[2]).write_text(json.dumps({'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(), 'cases': publish(cases)}, sort_keys=True, indent=2) + '\n')
