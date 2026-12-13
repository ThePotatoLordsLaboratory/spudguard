"""Generate spud-proto parity vectors from the production Python code (read-only).

Run (system python, outside the cargo sandbox; -B so no .pyc is written anywhere):

    python3 -I -B crates/spud-proto/tests/vectors/generate.py \
        $PYTHON_SOURCE \
        crates/spud-proto/tests/vectors

Outputs (deterministic for a given seed and Python version):
  cases.json          hand-picked tricky documents with Python's outcome
  floats.txt          "<f64 bits hex> <python repr>" lines
  float_parse.txt     "<decimal text> <f64 bits hex>" lines (Python float())
  random.jsonl        random documents: {"input": text, "canonical": ..., "digest": ...}
  alerts.json         intake.normalize() outputs for representative records
  digests.json        ledger / operator-audit / record / content-chain digests
"""
import hashlib
import json
import math
import os
import random
import re
import struct
import sys

sys.dont_write_bytecode = True
SOURCE, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, SOURCE)

from defense import Rejected, canonical, digest, strict_json  # noqa: E402
from intake import normalize  # noqa: E402

rng = random.Random(20261102)


def outcome(raw):
    try:
        value = strict_json(raw)
    except Rejected as exc:
        return {"status": "rejected", "code": str(exc)}
    except (ValueError, RecursionError) as exc:
        return {"status": "rejected", "code": "invalid_json:" + type(exc).__name__}
    try:
        text = canonical(value)
    except ValueError:
        return {"status": "noncanonical"}
    return {"status": "ok", "canonical": text, "digest": digest(value)}


# ---------------------------------------------------------------- tricky cases
TEXT_CASES = [
    '{}', '[]', 'null', 'true', 'false', '0', '-0', '1', '-1', '7',
    '9007199254740993', '9223372036854775807', '9223372036854775808', '-9223372036854775808',
    '-9223372036854775809', '18446744073709551615', '18446744073709551616',
    '123456789012345678901234567890123456789012345678901234567890',
    '-123456789012345678901234567890123456789012345678901234567890',
    '0.0', '-0.0', '1.0', '1e16', '1E16', '1e15', '1.5e16', '123456789012345.6', '1234567890123456.0',
    '12345678901234567.0', '0.1', '0.0001', '0.00001', '1e-7', '1.5e-7', '5e-324', '1.7976931348623157e308',
    '2.2250738585072014e-308', '-1.5', '100.0', '1e22', '1e21', '1.0e-5', '3.141592653589793', '1e-400',
    '-1e-400', '0.30000000000000004', '9007199254740993.0', '1e2', '12345678901234567890.0', '1E+2', '1e-0',
    '-0e0', '0e5', '2.5e-5', '1.23456789e-5', '99999999999999999.0', '0.000123', '1700000000.0',
    '1700000000.123456', '4102444800', '1e308', '-1e308',
    '"\\u0000"', '"\\u001f"', '"\\u007f"', '"\\u0080"', '"é"', '"\\u00e9"', '"\\ud83d\\ude00"',
    '"\U0001F600"', '"\\/"', '"/"', '"a\\"b\\\\c"', '"\\b\\f\\n\\r\\t"', '"\\uFFFF"', '"\\uffff"',
    '"\\u2028\\u2029"', '"日本語"', '"<script>&"', '"~ !"', '"\\uD834\\uDD1E"', '"\U0010FFFF"',
    '"\x7f"', '"tab\tinside"',
    '{"b":1,"a":2,"A":3,"_":4,"é":5,"\\ud83d\\ude00":6,"\\uffff":7,"aa":8,"":9,"a\\u0000":10}',
    '{"a":[1,{"b":[true,false,null,1.5,"x"]}],"c":{"d":{"e":{}}}}',
    ' \t\n\r{ "a" : [ 1 , 2 ] } \n',
    '[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]',
    '{"kind":"test","body":{"value":1},"previous":"' + '0' * 64 + '"}',
    # rejections (Python and Rust agree)
    '{"a":1,"a":2}', '{"type":"report","type":"query"}', '{"seconds":NaN}', 'NaN', 'Infinity', '-Infinity',
    '[NaN]', '[1,]', '{"a":1,}', '01', '1.', '.5', '+1', '1e', '"\x01"', "'a'", '[1 2]', '', ' ', 'nul',
    'tru', '{"a"}', '{1:2}', '"\\x41"', '"\\u12"', '[', '"abc', '{"a":1}x', '[1]]', '-', '--1', '1.e5',
    '"\\U0001F600"', '{"a":{"b":1,"b":1}}', '[{"x":1,"x":1}]', '1' * 4301, '-' + '1' * 4301,
    # registered divergences (Python accepts; Rust rejects)
    '"\\ud800"', '"\\udc00"', '"\\ud800\\u0041"', '"\\ude00\\ud83d"', '1e400', '-1e400', '[1e999]',
]
BYTE_CASES = [
    b'\xef\xbb\xbf{}',          # UTF-8 BOM (Python bytes path accepts via utf-8-sig)
    b'"\xff"',                  # invalid UTF-8
    b'"\xed\xa0\x80"',          # CESU surrogate (Python surrogatepass accepts)
    b'"\xc3\xa9"',              # valid é
    b'1' * 4300,                # exactly at Python's digit limit
]
DIVERGENCES = {
    '"\\ud800"': "json_lone_surrogate", '"\\udc00"': "json_lone_surrogate",
    '"\\ud800\\u0041"': "json_lone_surrogate", '"\\ude00\\ud83d"': "json_lone_surrogate",
    '1e400': "nonfinite_json", '-1e400': "nonfinite_json", '[1e999]': "nonfinite_json",
}
BYTE_DIVERGENCES = {b'\xef\xbb\xbf{}': "invalid_json_encoding", b'"\xed\xa0\x80"': "invalid_json_encoding"}

cases = []
for text in TEXT_CASES:
    raw = text.encode('utf-8')
    entry = {"input_hex": raw.hex(), "python": outcome(raw)}
    if text in DIVERGENCES:
        entry["rust_rejects"] = DIVERGENCES[text]
    cases.append(entry)
for raw in BYTE_CASES:
    entry = {"input_hex": raw.hex(), "python": outcome(raw)}
    if raw in BYTE_DIVERGENCES:
        entry["rust_rejects"] = BYTE_DIVERGENCES[raw]
    cases.append(entry)
with open(os.path.join(OUT, 'cases.json'), 'w') as f:
    json.dump({"python": sys.version.split()[0], "cases": cases}, f, indent=1)


# ---------------------------------------------------------------- floats
def bits(x):
    return struct.unpack('>Q', struct.pack('>d', x))[0]


floats = [0.0, -0.0, 1.0, -1.0, 0.1, 0.2, 0.3, 1e16, 1e15, 9999999999999998.0, 1e-4, 1e-5, 0.00012345,
          5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 1e22, 1e23, 1e21, 123456789.0,
          1234567890123456.0, 12345678901234568.0, math.pi, math.e, 1 / 3, 2 / 3, 100.0, 1700000000.0,
          1700000000.5, 4102444800.0]
for exp in range(-330, 310):
    for mant in (1.0, 1.5, 2.0, 9.999999999999999, 5.0, 3.3):
        try:
            x = float(f'{mant}e{exp}')
        except OverflowError:
            continue
        if math.isfinite(x):
            floats.append(x)
while len(floats) < 25000:
    x = struct.unpack('>d', struct.pack('>Q', rng.getrandbits(64)))[0]
    if math.isfinite(x):
        floats.append(x)
for _ in range(8000):
    floats.append(round(rng.uniform(-1e6, 1e6), rng.randint(0, 12)))
    floats.append(rng.random() * 10 ** rng.randint(-8, 20))
with open(os.path.join(OUT, 'floats.txt'), 'w') as f:
    for x in floats:
        f.write('%016x %s\n' % (bits(x), repr(x)))

parse_texts = ['0.1', '1e23', '8.98846567431158e307', '2.2250738585072011e-308', '4.9406564584124654e-324',
               '1.00000000000000011102230246251565404236316680908203125',
               '1.00000000000000011102230246251565404236316680908203124',
               '1.00000000000000011102230246251565404236316680908203126',
               '9007199254740993', '0.30000000000000004441', '123456789012345678901234567890e-10']
for _ in range(6000):
    digits = ''.join(rng.choice('0123456789') for _ in range(rng.randint(1, 30)))
    point = rng.randint(0, len(digits))
    text = (digits[:point].lstrip('0') or '0') + '.' + (digits[point:] or '0')
    if rng.random() < 0.5:
        text += 'e' + str(rng.randint(-330, 310))
    if rng.random() < 0.3:
        text = '-' + text
    parse_texts.append(text)
with open(os.path.join(OUT, 'float_parse.txt'), 'w') as f:
    for text in parse_texts:
        x = float(text)
        if math.isfinite(x):
            f.write('%s %016x\n' % (text, bits(x)))


# ---------------------------------------------------------------- random documents
def rand_string():
    out = []
    for _ in range(rng.randint(0, 12)):
        r = rng.random()
        if r < 0.45:
            out.append(chr(rng.randint(0x20, 0x7e)))
        elif r < 0.55:
            out.append(chr(rng.choice(list(range(0, 0x20)) + [0x7f])))
        elif r < 0.7:
            out.append(chr(rng.randint(0x80, 0x7ff)))
        elif r < 0.85:
            c = rng.randint(0x800, 0xffff)
            out.append(chr(c if not 0xd800 <= c <= 0xdfff else 0x4e00))
        elif r < 0.95:
            out.append(chr(rng.randint(0x10000, 0x10ffff)))
        else:
            out.append(rng.choice(['"', '\\', '/', ' ', '﻿']))
    return ''.join(out)


def rand_scalar():
    r = rng.random()
    if r < 0.05:
        return None
    if r < 0.1:
        return rng.random() < 0.5
    if r < 0.3:
        return rng.randint(-2 ** rng.randint(1, 200), 2 ** rng.randint(1, 200))
    if r < 0.5:
        while True:
            x = struct.unpack('>d', struct.pack('>Q', rng.getrandbits(64)))[0]
            if math.isfinite(x):
                return x
    if r < 0.6:
        return rng.random() * 10 ** rng.randint(-10, 25)
    return rand_string()


def rand_value(depth=0):
    r = rng.random()
    if depth >= 5 or r < 0.45:
        return rand_scalar()
    if r < 0.7:
        return [rand_value(depth + 1) for _ in range(rng.randint(0, 5))]
    return {rand_string(): rand_value(depth + 1) for _ in range(rng.randint(0, 5))}


with open(os.path.join(OUT, 'random.jsonl'), 'w') as f:
    for _ in range(4000):
        value = rand_value()
        ensure_ascii = rng.random() < 0.5
        indent = rng.choice([None, None, 1, 2])
        text = json.dumps(value, ensure_ascii=ensure_ascii, indent=indent, allow_nan=False)
        result = outcome(text.encode('utf-8'))
        assert result["status"] == "ok", (text, result)
        f.write(json.dumps({"input": text, "canonical": result["canonical"], "digest": result["digest"]}) + '\n')


# ---------------------------------------------------------------- alerts (real intake.normalize)
def wazuh(level=10, **extra):
    record = {'timestamp': '2026-10-31T06:00:00.000+0000', 'id': '1793426400.1',
              'rule': {'id': '5712', 'level': level, 'description': 'Synthetic repeated authentication failures',
                       'groups': ['sshd', 'authentication_failed']},
              'agent': {'id': '001', 'name': 'TEST_ENDPOINT_PRIVATE'},
              'manager': {'name': 'asset15.example.test'},
              'full_log': 'Oct 31 06:00:00 host sshd[1]: Failed password for x from 192.0.2.20 port 22 ssh2',
              'data': {'srcip': '192.0.2.20', 'dstuser': 'PRIVATE_USER'}}
    record.update(extra)
    return record


alert_inputs = [
    (wazuh(), 'wazuh-alert', 'wazuh-local'),
    (wazuh(3), 'wazuh-alert', 'collector.example.test'),
    (wazuh(13, syscheck={'path': '/etc/systemd/system/x.service', 'event': 'added'},
           rule={'id': '554', 'level': 13, 'description': 'File added', 'groups': ['ossec', 'syscheck']}),
     'wazuh-alert', 'wazuh-local'),
    (wazuh(5, rule={'id': '5715', 'level': 5, 'description': 'sshd: authentication success.', 'groups': ['sshd']},
           full_log='Oct 31 06:00:00 host sshd[1]: Accepted publickey for u from 198.51.100.57 port 51234 ssh2: ED25519 SHA256:x',
           data={'srcip': '198.51.100.57', 'srcport': '51234'}), 'wazuh-alert', 'wazuh-local'),
    ({'event_type': 'alert', 'timestamp': '2026-10-31T00:03:08.123456-05:00', 'src_ip': '198.51.100.12',
      'src_port': 45577, 'dest_ip': '224.0.0.251', 'dest_port': 5353, 'proto': 'UDP',
      'alert': {'severity': 2, 'signature_id': 2009967, 'signature': 'ET P2P eMule KAD é', 'category': 'P2P',
                'action': 'allowed', 'rev': 3}}, 'suricata-eve', 'eve-import'),
    ({'@timestamp': 1761886988, 'event': {'kind': 'alert', 'severity': 73, 'action': 'Blocked'},
      'log': {'level': 'warning'}, 'source': {'ip': '2001:db8::1', 'port': 443},
      'destination': {'ip': '192.0.2.9'}, 'network': {'transport': 'TCP'},
      'rule': {'id': 'R-1', 'name': 'ecs rule', 'category': 'policy', 'version': '7'}}, 'ecs-alert', 'ecs-import'),
    ({'@timestamp': 1761886988.25, 'event.kind': 'alert', 'log.level': 'critical', 'source.ip': '198.51.100.69'},
     'ecs-alert', 'ecs-import'),
    (json.load(open(os.path.join(SOURCE, 'fixtures', 'unifi-mdns-manual.json'))), 'unifi-manual-v1', 'unifi-manual'),
]
alerts = []
for record, fmt, collector in alert_inputs:
    # Imported source fixtures are private: substitute before normalizing or hashing.
    record = json.loads(re.sub(r"(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)", "192.0.2.20", json.dumps(record)))
    item = normalize(record, fmt, collector)
    alerts.append({"item": item, "canonical": canonical(item), "digest": digest(item),
                   "source_digest": digest(record)})
with open(os.path.join(OUT, 'alerts.json'), 'w') as f:
    json.dump(alerts, f, indent=1, ensure_ascii=True)


# ---------------------------------------------------------------- chain digests
ZERO = '0' * 64
ledger = []
previous = ZERO
for kind, body in [('test', {'value': 1}), ('case_opened', {'event_id': 'evt-' + 'a' * 64, 'at': 1761886988.5}),
                   ('unicode', {'text': 'café \U0001F600 \x00', 'n': [1, 2.0, -0.0, 10 ** 30]})]:
    hashed = digest({'kind': kind, 'body': body, 'previous': previous})
    ledger.append({'kind': kind, 'body_stored': canonical(body), 'previous': previous, 'hash': hashed})
    previous = hashed
audit = []
previous = ZERO
for body in [{'actor': 'owner', 'kind': 'login', 'at': 1761886988.0, 'data': {}},
             {'actor': 'owner', 'kind': 'note', 'at': 1761886999.25, 'data': {'event_id': 'evt-' + 'b' * 64}}]:
    hashed = digest({'body': body, 'previous': previous})
    audit.append({'body': canonical(body), 'previous': previous, 'hash': hashed})
    previous = hashed
record = {'id': 'evt-' + 'c' * 64, 'body': '{"a":1}', 'body_digest': digest({'a': 1}), 'state': 'needs_review',
          'attempts': 1, 'result': None, 'created': 1761886988.0, 'updated': 1761886990.5,
          'archived': 1761890000.0, 'notification': None, 'delivery_attempts': '[]'}
record_digest = digest(record)
chain = hashlib.sha256()
for rid, sha in sorted([(record['id'], record_digest), ('evt-' + 'd' * 64, digest({'x': 1}))]):
    chain.update(canonical([rid, sha]).encode() + b'\n')
with open(os.path.join(OUT, 'digests.json'), 'w') as f:
    json.dump({'ledger': ledger, 'audit': audit,
               'record': {'record': canonical(record), 'record_digest': record_digest},
               'content_chain': {'records': [[record['id'], record_digest], ['evt-' + 'd' * 64, digest({'x': 1})]],
                                 'digest': chain.hexdigest()}}, f, indent=1)
print('ok', len(cases), len(floats), len(parse_texts), len(alerts))
