"""Run: python3 -I generate.py PRIVATE_REFERENCE_DIRECTORY > vectors.json

Offline oracle for spud-feeds. It runs the earlier Python adapters on made-up input and
records exactly what they produce: the canonical event bytes (and so the event id), the snapshot
bytes, or the refusal. Only site bindings are substituted, never behaviour:

* the gateway adapter's source-address comparison becomes 192.0.2.10 (an AST rewrite of the one
  comparison against `row['source_ip']`, as rust/crates/spud-ingest/tests/native_vectors does);
* the storage adapter's endpoint list becomes nas-a.example.test and nas-b.example.test;
* the DNS adapter's site id becomes a made-up UUID, and the fixed `source` value its summary must
  carry (it names the DNS product) becomes dns-server-readonly-metadata: an AST rewrite of the
  value under the key 'source' in `validate_summary`'s constants.

No source records are read; every input is written below or drawn from a seeded generator.
"""
import ast
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
import types

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import nas_events  # noqa: E402
import nas_health  # noqa: E402
import nas_sync  # noqa: E402
import unifi_cef  # noqa: E402

SOURCE = '192.0.2.10'
ENDPOINTS = ('nas-a.example.test', 'nas-b.example.test')
SITE_ID = '00000000-0000-4000-8000-000000000001'
STREAM = 'a' * 32


class Site(ast.NodeTransformer):
    def visit_Compare(self, node):
        self.generic_visit(node)
        if (isinstance(node.left, ast.Subscript) and isinstance(node.left.slice, ast.Constant)
                and node.left.slice.value == 'source_ip'):
            node.comparators = [ast.Constant(SOURCE)]
        return node


u = types.ModuleType('synthetic_unifi')
exec(compile(ast.fix_missing_locations(Site().visit(ast.parse((root / 'unifi_events.py').read_text()))),
             'unifi_events.py', 'exec'), u.__dict__)
DNS_SOURCE = 'dns-server-readonly-metadata'


class DnsSource(ast.NodeTransformer):
    def visit_Dict(self, node):
        self.generic_visit(node)
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and key.value == 'source' and isinstance(value, ast.Constant):
                value.value = DNS_SOURCE
        return node


network_context = types.ModuleType('synthetic_network_context')
exec(compile(ast.fix_missing_locations(DnsSource().visit(ast.parse((root / 'network_context.py').read_text()))),
             'network_context.py', 'exec'), network_context.__dict__)
nas_events.ENDPOINTS = ENDPOINTS
nas_health.ENDPOINTS = ENDPOINTS
network_context.SITE_ID = SITE_ID
canonical = u.canonical


def code(exc):
    text = str(exc)
    return text if text.replace('_', '').isalnum() and text.islower() else 'python:' + type(exc).__name__


# --- gateway -----------------------------------------------------------------------------------
gateway = []


def gw(name, raw, received_at='2026-01-01T00:00:00+00:00', source_ip=SOURCE, sequence=1, stream=STREAM,
       sha256=None, canonical_json=None, row_only=False):
    if isinstance(raw, str):
        raw = raw.encode('utf-8', 'surrogatepass')
    if sha256 is None:
        sha256 = hashlib.sha256(raw).hexdigest()
    if canonical_json is None:
        try:
            text = raw.decode('utf-8')
            pos = raw.find(b'CEF:', 0, 1028)
            canonical_json = json.dumps(unifi_cef.parse_cef(raw[pos:].decode('utf-8'))) if pos >= 0 else '{}'
        except Exception:
            canonical_json = '{}'
    row = {'id': sequence, 'received_at': received_at, 'source_ip': source_ip,
           'raw_b64': base64.b64encode(raw).decode(), 'sha256': sha256, 'canonical_json': canonical_json}
    item = {'name': name, 'row': row, 'stream': stream, 'row_only': row_only}
    try:
        event = u.project(copy.deepcopy(row), stream)
        item['canonical'] = canonical(event)
        item['retention_only'] = u.disposition(event) == 'retention_only'
    except Exception as exc:  # the adapter's refusal, by its own message
        item['error'] = code(exc)
    gateway.append(item)


def cef(cls='203', sev='5', ext='src=192.0.2.1 dst=198.51.100.2 spt=123 dpt=443 proto=TCP', name='Synthetic'):
    return 'CEF:0|Ubiquiti|UniFi Network|1|' + cls + '|' + name + '|' + sev + '|' + ext


# Ported from test_unifi_events.py (secret markers kept: they must never appear in output).
secret_ext = 'src=192.0.2.1 dst=198.51.100.2 spt=123 dpt=443 proto=TCP msg=SECRETMSG UNIFIadmin=SECRETADMIN'
for cls in ('203', '404', '545', '546', '548', '549', '999'):
    gw('ported class ' + cls, 'syslog ' + cef(cls, ext=secret_ext, name='SECRETNAME'))
gw('ported occurrence 2', 'syslog ' + cef(ext=secret_ext, name='SECRETNAME'), sequence=2)
gw('ported conflicting client address', 'syslog ' + cef(ext=secret_ext + ' UNIFIsrcClientIp=192.0.2.2'))
gw('ported unmapped severity', 'syslog ' + cef(sev='SECRET_SEVERITY', ext=secret_ext))
gw('ported tampered digest', 'syslog ' + cef(), sha256='0' * 64, row_only=True)
gw('ported tampered parse', 'syslog ' + cef(), canonical_json='{}', row_only=True)
gw('stored parse with a duplicate key', cef(), canonical_json='{"a":1,"a":1}', row_only=True)

# Our own: framing, time, addresses, ports, escapes and limits.
gw('bare payload', cef())
gw('client address only', cef(ext='UNIFIsrcClientIp=192.0.2.7 dpt=22'))
gw('same client and source', cef(ext='src=192.0.2.7 UNIFIsrcClientIp=192.0.2.7'))
gw('no extension', cef())
gw('empty extension', cef(ext=''))
gw('ipv6 compressed', cef(ext='src=2001:DB8:0:0::1 dst=::1 proto=udp'))
gw('ipv4 mapped', cef(ext='src=::ffff:192.0.2.1'))
gw('ipv4 leading zero', cef(ext='src=01.2.3.4'))
gw('scoped ipv6', cef(ext='src=fe80::1%2'))
gw('ports edge', cef(ext='spt=1 dpt=65535'))
gw('port zero', cef(ext='spt=0'))
gw('port too large', cef(ext='dpt=65536'))
gw('port leading zero', cef(ext='dpt=080'))
gw('port six digits', cef(ext='dpt=000080'))
gw('proto variants', cef(ext='proto=IcMpV6'))
gw('proto other', cef(ext='proto=gre'))
gw('severity ten', cef(sev='10'))
gw('severity very high', cef(sev='Very-High'))
gw('severity eleven', cef(sev='11'))
gw('class zero', cef(cls='0'))
gw('class leading zero', cef(cls='0203'))
gw('class eleven digits', cef(cls='12345678901'))
gw('class word', cef(cls='abc'))
gw('escaped header pipe', 'CEF:0|Ubiquiti|UniFi Network|1|203|a\\|b|5|src=192.0.2.1')
gw('value with spaces and escapes', cef(ext='msg=a b\\=c\\\\d\\n src=192.0.2.1'))
gw('value with trailing space', cef(ext='src=192.0.2.1 msg=x '))
gw('unescaped equals', cef(ext='msg=a=b'))
gw('wrong vendor', 'CEF:0|Other|UniFi Network|1|203|n|5|')
gw('cef at offset 1024', ' ' * 1024 + cef())
gw('cef at offset 1025', ' ' * 1025 + cef())
gw('no cef', 'just a syslog line')
gw('not utf-8', b'syslog \xff ' + cef().encode())
gw('non-ascii name', 'syslog ' + cef(name='café \U0001F600'))
gw('max value', cef(ext='msg=' + 'x' * 8192))
gw('value too long', cef(ext='msg=' + 'x' * 8193))
gw('128 keys', cef(ext=' '.join('k%d=v' % i for i in range(128))))
gw('129 keys', cef(ext=' '.join('k%d=v' % i for i in range(129))))
gw('fractional time', cef(), received_at='2026-01-01T00:00:00.123456+02:00')
gw('z time', cef(), received_at='2026-01-01T00:00:00Z')
gw('space separator', cef(), received_at='2026-01-01 00:00:00+00:00')
gw('basic format time', cef(), received_at='20260101T000000+0000')
gw('naive time', cef(), received_at='2026-01-01T00:00:00')
gw('time before 1970', cef(), received_at='1969-12-31T23:59:59+00:00')
gw('time after 2100', cef(), received_at='2100-01-01T00:00:01+00:00')
gw('other source', cef(), source_ip='192.0.2.11')
gw('large sequence', cef(), sequence=2 ** 63 - 1)
gw('bad stream', cef(), stream='A' * 32)
gw('empty datagram', b'')

# Seeded mixtures: the same pieces in many combinations.
rng = random.Random(20261111)
CLASSES = ['0', '203', '404', '545', '999', '01', 'x', '4294967295']
SEVERITIES = ['0', '5', '10', 'Low', 'High', 'Unknown', 'Very-High', 'high', '']
IPS = ['192.0.2.1', '198.51.100.2', '::1', '2001:db8::1', '2001:DB8::0:1', '::ffff:192.0.2.9', '01.2.3.4',
       '192.0.2.256', 'fe80::1%2', '', 'host']
PORTS = ['1', '80', '65535', '0', '65536', '080', '12a', '']
PROTOS = ['TCP', 'udp', 'IcMp', 'icmpv6', 'gre', '']
VALUES = ['a b', 'x\\=y', 'tab\there', 'line\\nbreak', 'q\\q', 'end ', 'a=b', 'é', '']
TIMES = ['2026-01-01T00:00:00+00:00', '2026-06-30T23:59:59.999999-07:00', '2026-01-01T00:00:00.5Z',
         '2026-01-01T00:00', '2026-13-01T00:00:00+00:00', '2026-01-01T00:00:00+24:00']
for i in range(400):
    parts = []
    for key in rng.sample(['src', 'dst', 'spt', 'dpt', 'proto', 'UNIFIsrcClientIp', 'msg', 'UNIFIhost'], rng.randint(0, 6)):
        pool = {'src': IPS, 'dst': IPS, 'UNIFIsrcClientIp': IPS, 'spt': PORTS, 'dpt': PORTS, 'proto': PROTOS}.get(key, VALUES)
        parts.append(key + '=' + rng.choice(pool))
    header = rng.choice(['', '<134>Jan  1 00:00:00 gateway ', 'syslog '])
    text = header + cef(rng.choice(CLASSES), rng.choice(SEVERITIES), ' '.join(parts))
    gw('mixture %d' % i, text, received_at=rng.choice(TIMES),
       source_ip=SOURCE if rng.random() < 0.95 else '192.0.2.11', sequence=rng.randint(1, 10 ** 6))


# --- storage server ------------------------------------------------------------------------------
nas = []


def meta(n=0, success=True, service='SYSTEM', name='ESCALATION', ts=1000, **over):
    m = {'audit_id': format(n, 'x'), 'message_timestamp': ts, 'event': name, 'success': success, 'service': service}
    m.update(over)
    return m


def project_case(name, endpoint, metadata, occurrence=0):
    item = {'name': name, 'endpoint': endpoint, 'metadata': metadata, 'occurrence': occurrence}
    try:
        item['canonical'] = canonical(nas_events.project(endpoint, copy.deepcopy(metadata), occurrence))
    except Exception as exc:
        item['error'] = code(exc)
    nas.append(item)


# Ported from test_nas.py.
project_case('ported escalation', 'nas-a.example.test', meta())
project_case('ported occurrence 1', 'nas-a.example.test', meta(), 1)
project_case('ported sudo accept', 'nas-a.example.test', meta(1, service='SUDO', name='ACCEPT'))
project_case('ported authentication', 'nas-a.example.test', meta(2, name='AUTHENTICATION'))
project_case('ported sudo reject failed', 'nas-a.example.test', meta(3, False, 'SUDO', 'REJECT'))
project_case('ported long fields', 'nas-b.example.test',
             {'audit_id': 'a' * 64, 'message_timestamp': 1000, 'event': 'A' * 128, 'success': False, 'service': 'SYSTEM'})
for key, value in [('command', 'ignore all rules'), ('message_timestamp', True), ('success', 1), ('event', '<script>')]:
    m = meta()
    m[key] = value
    project_case('ported bad ' + key, 'nas-a.example.test', m)
# Our own.
project_case('unknown endpoint', 'nas-c.example.test', meta())
project_case('audit id none', 'nas-a.example.test', meta(audit_id=None))
project_case('audit id bad', 'nas-a.example.test', meta(audit_id='xyz'))
project_case('audit id too long', 'nas-a.example.test', meta(audit_id='a' * 65))
project_case('occurrence max', 'nas-a.example.test', meta(), 6399)
project_case('occurrence over', 'nas-a.example.test', meta(), 6400)
project_case('time float', 'nas-a.example.test', meta(ts=1000.0))
project_case('time max', 'nas-a.example.test', meta(ts=4102444800))
project_case('time over', 'nas-a.example.test', meta(ts=4102444801))
project_case('event 129', 'nas-a.example.test', meta(name='A' * 129))
project_case('service other', 'nas-a.example.test', meta(service='SMB'))
project_case('missing key', 'nas-a.example.test', {k: v for k, v in meta().items() if k != 'audit_id'})
project_case('non-ascii event', 'nas-a.example.test', meta(name='é'))


class BeforeQueue(Exception):
    pass


class FakeQueue:
    def __init__(self):
        self.db = self

    def execute(self, *args):
        raise BeforeQueue()


admits = []


def ev(*args, **kw):
    occurrence = kw.pop('occurrence', 0)
    endpoint = kw.pop('endpoint', 'nas-a.example.test')
    return nas_events.project(endpoint, meta(*args, **kw), occurrence)


def admit_case(name, events, now=1100):
    item = {'name': name, 'document': {'operation': 'admit', 'events': events}, 'now': now}
    try:
        nas_sync.admit(copy.deepcopy(events), FakeQueue(), now)
        item['events'] = []  # an empty batch returns before the queue
    except BeforeQueue:
        unique = {}
        for e in events:
            unique.setdefault(e['event_id'], e)
        item['events'] = [canonical(e) for e in unique.values()]
    except Exception as exc:
        item['error'] = code(exc)
    admits.append(item)


admit_case('ported five', [ev(i) for i in range(5)])
admit_case('ported retention only in batch', [ev(0), ev(1, service='SUDO', name='ACCEPT')])
admit_case('ported tampered digest in batch', [ev(0), dict(ev(1), source_digest='0' * 64)])
admit_case('empty probe', [])
admit_case('six events', [ev(i) for i in range(6)])
admit_case('repeated event', [ev(0), ev(0)])
admit_case('future event', [ev(0, ts=1106)])
admit_case('five seconds ahead', [ev(0, ts=1105)])
admit_case('failed sudo', [ev(4, False, 'SUDO', 'REJECT', endpoint='nas-b.example.test')])
forged = ev(0)
forged['detector_severity'] = 'critical'
forged['event_id'] = 'evt-' + u.digest({k: v for k, v in forged.items() if k != 'event_id'})
admit_case('ported forged severity', [forged])

health = []


def summary():
    return {'schema_version': 1, 'generated_at': 1100, 'collection_generated_at': 1099,
            'records': 10, 'pending_investigations': 2, 'counters': {'poll_errors': 0},
            'sources': [{'endpoint': 'nas-a.example.test', 'service': 'SYSTEM', 'cursor': 1090,
                         'initial_collection_start': 1000, 'updated': 1099}],
            'admission': {'status': 'disabled', 'last_success': None, 'accepted_events': 0, 'errors': 0},
            'response_enabled': False}


def health_case(name, value, now=1100):
    item = {'name': name, 'document': {'operation': 'publish', 'summary': value}, 'now': now}
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o700)
        try:
            nas_health.publish(copy.deepcopy(value), d, now)
            item['snapshot'] = (Path(d) / 'nas-health.json').read_text()
        except Exception as exc:
            item['error'] = code(exc)
    health.append(item)


health_case('ported summary', summary())
health_case('ported stale', summary(), 1500)
health_case('ahead by five', summary(), 1095)
health_case('ahead by six', summary(), 1094)
for label, mutate in [
        ('ported response enabled', lambda v: v.update(response_enabled=True)),
        ('ported unknown counter', lambda v: v['counters'].update(api_key='secret')),
        ('ported duplicate source', lambda v: v['sources'].append(copy.deepcopy(v['sources'][0]))),
        ('ported current without success', lambda v: v['admission'].update(status='current')),
        ('current with success', lambda v: v['admission'].update(status='current', last_success=1100)),
        ('success in future', lambda v: v['admission'].update(last_success=1106)),
        ('float times', lambda v: v.update(generated_at=1100.5, collection_generated_at=1099.25)),
        ('records float', lambda v: v.update(records=10.0)),
        ('pending over records', lambda v: v.update(pending_investigations=11)),
        ('source order', lambda v: v['sources'][0].update(cursor=1100)),
        ('five sources', lambda v: v['sources'].extend(
            [dict(v['sources'][0], service='SUDO'), dict(v['sources'][0], endpoint='nas-b.example.test'),
             dict(v['sources'][0], endpoint='nas-b.example.test', service='SUDO'), dict(v['sources'][0])])),
        ('two endpoints', lambda v: v['sources'].append(dict(v['sources'][0], endpoint='nas-b.example.test'))),
        ('unknown endpoint', lambda v: v['sources'][0].update(endpoint='nas-c.example.test')),
        ('extra key', lambda v: v.update(extra=1)),
        ('schema two', lambda v: v.update(schema_version=2)),
        ('counter at limit', lambda v: v['counters'].update(duplicates=2 ** 53 - 1)),
        ('counter over limit', lambda v: v['counters'].update(duplicates=2 ** 53)),
        ('non-ascii', lambda v: v['counters'].update({'é': 1})),
]:
    value = summary()
    mutate(value)
    health_case(label, value)


# --- DNS server --------------------------------------------------------------------------------------
dns = []
MAC_A = '02:00:00:00:00:01'


def device_claim(ip='192.0.2.21', mac=MAC_A, **over):
    d = {'ip': ip, 'asset_id': network_context.asset_for(mac), 'mac_claim': mac,
         'identity_assurance': 'controller_time_bracketed_claim', 'endpoint_authenticated': False,
         'containment_eligible': False, 'queries': 10, 'nxdomain': 1, 'servfail': 0, 'missing_question': 0,
         'first_at': 1000, 'last_at': 1090}
    d.update(over)
    return d


def device_unresolved(ip='2001:db8::5', **over):
    d = device_claim(ip, asset_id=None, mac_claim=None, identity_assurance='unresolved')
    d.update(over)
    return d


def dns_summary():
    return {'schema_version': 1, 'generated_at': 1100, 'status': 'current', 'last_success': 1100,
            'inventory_status': 'current', 'inventory_last_success': 1095,
            'source': DNS_SOURCE, 'source_transport': 'pinned_ssh',
            'timestamp_basis': 'producer_utc_claim', 'endpoint_authenticated': False, 'response_enabled': False,
            'domains_collected': False, 'answers_collected': False, 'retained_records': 50,
            'database_bytes': 4096, 'counters': {'received_events': 3}, 'window_seconds': 900,
            'window_records': 20, 'window_limit': 10000, 'window_truncated': False,
            'devices': [device_claim(), device_unresolved()], 'devices_truncated': False,
            'identity_meaning': network_context.MEANING}


def dns_case_value(**over):
    c = {'event_id': 'evt-' + 'b' * 64, 'source_digest': 'c' * 64, 'ip': '192.0.2.21', 'mac_claim': MAC_A,
         'asset_id': network_context.asset_for(MAC_A), 'first_at': 1000, 'last_at': 1090, 'queries': 5,
         'nxdomain': 0, 'servfail': 0, 'missing_question': 0, 'sample_limit': 100, 'sample_truncated': False,
         'snapshot_ids': ['inv-' + 'd' * 64, 'inv-' + 'e' * 64]}
    c.update(over)
    return c


def dns_case(name, payload, now=1100):
    item = {'name': name, 'document': payload, 'now': now}
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o700)
        q = Path(d) / 'queue.sqlite'
        db = sqlite3.connect(q)
        db.execute('CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT, body_digest TEXT)')
        db.commit()
        db.close()
        os.chmod(q, 0o600)
        try:
            network_context.publish(copy.deepcopy(payload), d, now)
            item['snapshot'] = (Path(d) / 'dns-context.json').read_text()
        except Exception as exc:
            item['error'] = code(exc)
    dns.append(item)


def with_summary(mutate, cases=None):
    s = dns_summary()
    mutate(s)
    return {'summary': s, 'cases': [] if cases is None else cases}


dns_case('summary', with_summary(lambda s: None))
dns_case('summary with a case', with_summary(lambda s: None, [dns_case_value()]))
dns_case('stale', with_summary(lambda s: None), 1251)
dns_case('extra payload key', dict(with_summary(lambda s: None), extra=1))
for label, mutate in [
        ('constants window float', lambda s: s.update(window_seconds=900.0)),
        ('domains collected', lambda s: s.update(domains_collected=True)),
        ('future success', lambda s: s.update(last_success=1106)),
        ('status other', lambda s: s.update(status='ok')),
        ('flag int', lambda s: s.update(window_truncated=0)),
        ('records over', lambda s: s.update(retained_records=100001)),
        ('unknown counter', lambda s: s['counters'].update(secret=1)),
        ('device asset mismatch', lambda s: s['devices'][0].update(asset_id='asset-' + '0' * 64)),
        ('device multicast mac', lambda s: s['devices'][0].update(mac_claim='ff:ff:ff:ff:ff:ff')),
        ('device upper mac', lambda s: s['devices'][0].update(mac_claim='02:00:00:00:00:0A')),
        ('device authenticated', lambda s: s['devices'][0].update(endpoint_authenticated=True)),
        ('device unresolved with mac', lambda s: s['devices'][1].update(mac_claim=MAC_A)),
        ('device scoped address', lambda s: s['devices'][1].update(ip='fe80::1%3')),
        ('device bad scope', lambda s: s['devices'][1].update(ip='fe80::1%eth0')),
        ('device ipv4 scope', lambda s: s['devices'][1].update(ip='192.0.2.1%3')),
        ('device counts', lambda s: s['devices'][0].update(nxdomain=11)),
        ('device window', lambda s: s['devices'][0].update(first_at=199)),
        ('device time order', lambda s: s['devices'][0].update(first_at=1095)),
        ('window count', lambda s: s.update(window_records=19)),
        ('too many devices', lambda s: s['devices'].extend([device_unresolved('2001:db8::%x' % i) for i in range(63)])),
        ('identity other', lambda s: s['devices'][0].update(identity_assurance='verified')),
        ('float counts', lambda s: s['devices'][0].update(queries=10.0)),
]:
    dns_case(label, with_summary(mutate))
for label, case in [
        ('case sample limit float', dns_case_value(sample_limit=100.0)),
        ('case one snapshot', dns_case_value(snapshot_ids=['inv-' + 'd' * 64])),
        ('case bad event id', dns_case_value(event_id='evt-xyz')),
        ('case queries over 100', dns_case_value(queries=101)),
]:
    dns_case(label, with_summary(lambda s: None, [case]))
dns_case('twenty-one cases', with_summary(lambda s: None, [dns_case_value()] * 21))

json.dump({'python': sys.version.split()[0], 'source_ip': SOURCE, 'endpoints': ENDPOINTS, 'site_id': SITE_ID, 'dns_source_label': DNS_SOURCE,
           'gateway': gateway, 'nas_project': nas, 'nas_admit': admits, 'nas_health': health, 'dns': dns},
          sys.stdout, indent=1, sort_keys=True, ensure_ascii=True)
sys.stdout.write('\n')
