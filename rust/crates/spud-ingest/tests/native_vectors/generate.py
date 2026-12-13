"""Run: python3 generate.py PRIVATE_REFERENCE_DIRECTORY
Synthetic offline oracle. Only site bindings are substituted before projection:
UniFi's source-IP comparison becomes 192.0.2.254; NAS ENDPOINTS becomes
nas-a.example.test. No deployed identity or source data is written to fixtures.
"""
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import types

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import nas_events as nas
import unifi_cef
import unifi_admit
import nas_sync
import notifications
import intake

class Site(ast.NodeTransformer):
    def visit_Compare(self, node):
        self.generic_visit(node)
        if (isinstance(node.left, ast.Subscript)
                and isinstance(node.left.slice, ast.Constant)
                and node.left.slice.value == 'source_ip'):
            node.comparators = [ast.Constant('192.0.2.254')]
        return node

u = types.ModuleType('synthetic_unifi')
exec(compile(ast.fix_missing_locations(Site().visit(ast.parse((root/'unifi_events.py').read_text()))),
             'unifi_events.py', 'exec'), u.__dict__)
nas.ENDPOINTS = ('nas-a.example.test',)
unifi_admit.validate, unifi_admit.disposition = u.validate, u.disposition
cases = []
class BeforeQueue(Exception): pass
class Queue:
    db = None
    def execute(self, *args): raise BeforeQueue()
    def __init__(self): self.db = self

def add(name, event, fmt, now=1100):
    validate = u.validate if fmt == 'unifi-cef-v1' else nas.validate
    item = dict(name=name, event=event, format=fmt, now=now)
    try:
        validate(event)
        item['canonical'] = u.canonical(event)
        item['priority'] = intake.priority(event, now)['score']
        # Notification admission must return without touching a database.
        notifications.admit(Queue(), event, now)
        try:
            if fmt == 'unifi-cef-v1': unifi_admit.admit([event], Queue())
            else: nas_sync.admit([event], Queue(), now)
        except BeforeQueue: item['admission'] = 'ok'
        except ValueError as exc: item['admission'] = str(exc)
    except ValueError as exc:
        error = str(exc)
        if 'address' in error or 'IP' in error: error = 'invalid_ip'
        item['error'] = error
    cases.append(item)

def mutate(name, base, path, value, fmt, remove=False):
    e = copy.deepcopy(base); dest = e
    for p in path[:-1]: dest = dest[p]
    if remove: del dest[path[-1]]
    else: dest[path[-1]] = value
    add(name, e, fmt)

def rehash(e):
    e.pop('event_id', None); e['event_id'] = 'evt-' + u.digest(e); return e

fmt = 'unifi-cef-v1'
def project(cls='203', sev='5', sequence=1):
    cef = f'CEF:0|Ubiquiti|UniFi Network|1|{cls}|Synthetic|{sev}|src=192.0.2.1 dst=198.51.100.2 spt=123 dpt=443 proto=TCP'
    raw = cef.encode()
    row = dict(id=sequence, received_at='2026-01-01T00:00:00+00:00', source_ip='192.0.2.254',
               raw_b64=base64.b64encode(raw).decode(), sha256=hashlib.sha256(raw).hexdigest(),
               canonical_json=json.dumps(unifi_cef.parse_cef(cef)))
    return row, u.project(row, 'a'*32)
u0 = project()[1]
for cls in ('0','203','404','545','546','548','549','999','9999999999'):
    for sev in ('0','1','2','3','4','5','6','7','8','9','10','Unknown','Low','Medium','High','Very-High'):
        row, e = project(cls, sev)
        add(f'class-{cls}-severity-{sev}', e, fmt)
        cases[-1]['projection_input'] = row
add('second-occurrence', project(sequence=2)[1], fmt)
for ts in (0, 0.0, -0.0, 1000, 1000.0, 0.125, 4102444800, 4102444800.0):
    e = copy.deepcopy(u0); e['observed_at'] = ts
    add(f'time-{repr(ts)}', rehash(e), fmt)
for key in u0:
    mutate('missing-'+key, u0, [key], None, fmt, True)
    mutate('wrong-type-'+key, u0, [key], {}, fmt)
mutate('extra', u0, ['extra'], 1, fmt)
for key, values in {
    'source_occurrence': [None, {}, {'stream':'a'*32, 'sequence':1,'extra':0}],
    'signature_id': ['', '01', '-1', '1'*11, 'é', 203],
    'observed_at': [-1, 4102444801, True, '1000'],
    'source_digest': ['', 'A'*64, 'a'*63, 'g'*64],
    'src_ip': ['192.0.2.01','2001:0db8::1','bad','fe80::1%eth0', True],
    'src_port': [0,65536,1.0,True,'1'],
    'transport': ['TCP','sctp',''],
    'detector_severity_raw': ['11','01','low','high','Very High',5],
    'event_id': ['evt-'+'0'*64, None],
    'schema_version': [True,1.0],
    'limitations': [['x'*65536]],
}.items():
    for i,v in enumerate(values): mutate(f'bad-{key}-{i}',u0,[key],v,fmt)
for key, values in {'stream':['A'*32,'a'*31, True], 'sequence':[0,-1,2**63,1.0,True]}.items():
    for i,v in enumerate(values): mutate(f'occurrence-{key}-{i}',u0,['source_occurrence',key],v,fmt)
for ip in ('2001:db8::1','::ffff:192.0.2.1',None):
    e=copy.deepcopy(u0); e['src_ip']=ip; e['src_port']=None; e['dst_port']=65535
    add('canonical-ip-'+str(ip),rehash(e),fmt)

fmt = 'truenas-audit-v1'
meta = dict(audit_id=None, message_timestamp=1000, event='ESCALATION', success=True, service='SYSTEM')
n0 = nas.project(nas.ENDPOINTS[0],meta)
for service in ('SYSTEM','SUDO'):
    for success in (False,True):
        for event in ('ESCALATION','ACCEPT','AUTHENTICATION','REJECT','A_.:-09'):
            m=dict(meta,service=service,success=success,event=event)
            add(f'{service}-{success}-{event}',nas.project(nas.ENDPOINTS[0],m),fmt)
for ts in (0,4102444800):
    add('integer-time-'+str(ts),nas.project(nas.ENDPOINTS[0],dict(meta,message_timestamp=ts)),fmt,ts-5 if ts else 0)
add('future-boundary',n0,fmt,995)
add('future-refusal',n0,fmt,994.999)
for occurrence in (0,1,6399):
    add('occurrence-'+str(occurrence),nas.project(nas.ENDPOINTS[0],dict(meta,audit_id='aF-09',event='A'*128),occurrence),fmt)
for key in n0:
    mutate('missing-'+key,n0,[key],None,fmt,True)
    mutate('wrong-type-'+key,n0,[key],{},fmt)
mutate('extra',n0,['extra'],True,fmt)
for key,values in {'endpoint':[None,'other.example.test',1], 'metadata':[None,{},dict(meta,extra=1)],
                   'occurrence':[-1,6400,True,0.0]}.items():
    for i,v in enumerate(values):mutate(f'source-{key}-{i}',n0,['source_occurrence',key],v,fmt)
for key,values in {'audit_id':['','z','a'*65,1], 'message_timestamp':[True,1000.0,-1,4102444801],
    'event':['','A'*129,'é','<script>','x y',None], 'success':[1,None,'true'],
    'service':['OTHER','system',None]}.items():
    for i,v in enumerate(values):mutate(f'metadata-{key}-{i}',n0,['source_occurrence','metadata',key],v,fmt)
for key in meta:mutate('missing-metadata-'+key,n0,['source_occurrence','metadata',key],None,fmt,True)
for key in n0['source_occurrence']:mutate('missing-source-'+key,n0,['source_occurrence',key],None,fmt,True)
mutate('extra-source',n0,['source_occurrence','extra'],0,fmt)
mutate('stored-id-mismatch',n0,['event_id'],'evt-'+'0'*64,fmt)
mutate('float-time-in-body',n0,['observed_at'],1000.0,fmt)
for f in ('unifi-cef-v1','truenas-audit-v1'):
    for v in (None, [], 1, 'x'):add('not-object',v,f)

out=Path(__file__).parent
(out/'vectors.json').write_text(json.dumps(cases,sort_keys=True,indent=2,allow_nan=False)+'\n')
files=('unifi_events.py','unifi_cef.py','unifi_admit.py','nas_events.py','nas_sync.py','nas_health.py','intake.py','notifications.py','defense.py')
(out/'SOURCES.txt').write_text('Synthetic vectors generated by running Python reference projectors, validators, admission gates, priority and notification eligibility.\nSite substitutions are documented in generate.py. No source records were used.\n'+''.join(f'{f} {hashlib.sha256((root/f).read_bytes()).hexdigest()}\n' for f in files))
print(len(cases), 'vectors')
