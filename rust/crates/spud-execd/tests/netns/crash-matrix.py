#!/usr/bin/env python3
"""Bounded parallel namespace cells; each worker owns its own nft/net/user ns."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
operations = ('admit-cold', 'admit', 'totp-good', 'totp-bad', 'totp-lockout', 'activate', 'renew', 'release',
              'guardian-keep', 'guardian-expire', 'guardian-uncertain', 'recovery-consume', 'recovery-pending', 'recovery-cancel', 'recovery-activate')

if len(sys.argv) > 2:
    operations = tuple(sys.argv[2:])

def invoke(op, index):
    p = subprocess.run([str(here/'run.sh'), 'crash', op, str(index)], capture_output=True, text=True, timeout=100)
    prefix = 'TRACE_JSON ' if index == 0 else 'CELL_JSON '
    results = [json.loads(line[len(prefix):]) for line in p.stdout.splitlines() if line.startswith(prefix)]
    if p.returncode or len(results) != 1:
        raise RuntimeError(f'{op}/{index}: {p.returncode}: {p.stdout} {p.stderr}')
    return results[0]

cells = []
with ThreadPoolExecutor(max_workers=8) as pool:
    discovery = {pool.submit(invoke, op, 0): op for op in operations}
    inventory = {discovery[f]: f.result() for f in as_completed(discovery)}
    assert all(inventory.values()), inventory
    tasks = {pool.submit(invoke, op, i): (op, i, label)
             for op in operations for i, label in enumerate(inventory[op], 1)}
    for f in as_completed(tasks):
        op, i, label = tasks[f]
        try:
            cell = f.result()
        except Exception as e:
            cell = dict(step=op, where=label, outcome=str(e).replace('\n', ' '), **{'pass': False})
        cell['index'] = i
        cells.append(cell)
        print(json.dumps(cell), flush=True)
cells.sort(key=lambda c: (operations.index(c['step']), c['index']))
Path(sys.argv[1]).write_text(json.dumps({'inventory': inventory, 'cells': cells}, indent=2))
print('| step | killed where | outcome after restart | pass or fail |')
print('| --- | --- | --- | --- |')
for c in cells:
    print('| {step} | {where} | {outcome} | {result} |'.format(**c, result='PASS' if c['pass'] else 'FAIL').replace('\n', ' '))
print(f"TOTAL {len(cells)} PASS {sum(c['pass'] for c in cells)} FAIL {sum(not c['pass'] for c in cells)}")
sys.exit(any(not c['pass'] for c in cells))
