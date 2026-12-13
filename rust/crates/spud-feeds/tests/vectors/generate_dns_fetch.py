"""Run: DNS_EXPORT_MODULE=<module name> python3 -I generate_dns_fetch.py PRIVATE_REFERENCE_DIRECTORY > dns_fetch.json

(DNS_EXPORT_MODULE names the DNS-side export module in the private reference directory; its
name is recorded privately, not here.)

Offline oracle for the DNS fetcher (spud_feeds::dns_fetch). It runs the earlier Python on
made-up input and records what it produces:

* the DNS server's restricted export (the DNS-side module's `export`) reads a made-up query-log
  database written below in a temporary directory, so the pages carry the real protocol shape,
  the real anchors and the real row digests;
* the old fetcher's store (`dns_store.Store`) admits those pages, resets and ages them out, and
  makes its summary; every result, refusal, next request and summary is recorded.

Only made-up values are used. Two substitutions keep machine facts out of the file: the export's
source file identity (device and inode of the temporary database) is replaced by fixed made-up
numbers in every recorded page and anchor, and the summary's fixed `source` label (it names the
DNS product) becomes dns-server-readonly-metadata. The store's `database_bytes` (the size of its
SQLite file) is left out: the new store is not SQLite and its size differs by design.
No source records are read.
"""
import copy
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import dns_store  # noqa: E402
import importlib  # noqa: E402

dns_export = importlib.import_module(os.environ['DNS_EXPORT_MODULE'])

DNS_SOURCE = 'dns-server-readonly-metadata'
FAKE_DEV, FAKE_INO = 2049, 131073
MAX_RECORDS = 300
NOW0 = 1767225600.25  # 2026-01-01T00:00:00.25Z
ADDRESSES = ['192.0.2.10', '192.0.2.11', '198.51.100.7', '2001:db8::5', 'fe80::1%2', '203.0.113.200']
STAMP_FORMS = ['%Y-%m-%d %H:%M:%S.{ms}', '%Y-%m-%dT%H:%M:%S.{us}', '%Y-%m-%d %H:%M:%S']


def stamp(t, form):
    import datetime
    dt = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).replace(tzinfo=None)
    return dt.strftime(form).replace('{ms}', '%03d' % (dt.microsecond // 1000)).replace('{us}', '%06d' % dt.microsecond)


def make_db(path):
    db = sqlite3.connect(path)
    db.execute('PRAGMA journal_mode=DELETE')
    db.execute('CREATE TABLE dns_logs(dlid INTEGER PRIMARY KEY, timestamp DATETIME, client_ip VARCHAR(39), protocol TINYINT,'
               ' response_type TINYINT, response_rtt REAL, rcode TINYINT, qname VARCHAR(255), qtype SMALLINT, qclass SMALLINT, answer TEXT)')
    db.execute('CREATE INDEX dns_logs_timestamp ON dns_logs(timestamp)')
    db.commit()
    return db


def add_rows(db, first, last, end):
    # The newest row is at `end`; each earlier one 3.5 s before the next.
    for i in range(first, last + 1):
        t = end - (last - i) * 3.5
        rcode = 3 if i % 7 == 0 else 2 if i % 11 == 0 else 0
        qtype = None if i % 13 == 0 else (1, 28, 65, 12)[i % 4]
        rtt = None if i % 3 == 0 else (12.5 + i if i % 2 else i)
        db.execute('INSERT INTO dns_logs VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                   (i, stamp(t, STAMP_FORMS[i % 3]), ADDRESSES[i % len(ADDRESSES)], i % 3, i % 4, rtt, rcode,
                    'name.example.test', qtype, 1, 'answer'))
    db.commit()


def fake_page(page):
    page = copy.deepcopy(page)
    page['source'] = {'dev': FAKE_DEV, 'ino': FAKE_INO}
    if page['next_anchor'] is not None:
        page['next_anchor']['source_dev'], page['next_anchor']['source_ino'] = FAKE_DEV, FAKE_INO
    return page


def real_anchor(anchor, path):
    if anchor is None:
        return None
    s = os.stat(path)
    return dict(anchor, source_dev=s.st_dev, source_ino=s.st_ino)


def code(error):
    text = str(error)
    return text if re.fullmatch('[a-z_]+', text) else 'source_timestamp_invalid'


def summary(store, now):
    value = store.summary(now)
    del value['database_bytes']
    value['source'] = DNS_SOURCE
    return value


def main():
    steps = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        os.chmod(tmp, 0o700)
        sdir = tmp / 'store'
        sdir.mkdir(mode=0o700)
        path = tmp / 'querylogs.db'
        db = make_db(path)
        store = dns_store.Store(sdir, max_records=MAX_RECORDS)

        def fetch(now, exported=None):
            request = store.request()
            page = dns_export.export(path, request['after_id'], request['limit'],
                                            anchor=real_anchor(request['anchor'], path), require_anchor=True)
            page = fake_page(page)
            page['exported_at'] = now if exported is None else exported
            return page

        def admit(page, now, record_page=True):
            before = store.request()
            step = {'op': 'admit', 'now': now, 'page': page, 'request_before': before}
            try:
                step['result'] = store.admit(copy.deepcopy(page), now)
                step['error'] = None
            except ValueError as error:
                step['result'] = None
                step['error'] = code(error)
            step['request_after'] = store.request()
            steps.append(step)

        def summarise(now):
            steps.append({'op': 'summary', 'now': now, 'summary': summary(store, now)})

        summarise(NOW0)  # empty store: nothing ever succeeded
        add_rows(db, 1, 30, NOW0 - 1000)
        now = NOW0
        page = fetch(now)
        # Refusals of a tampered initial page; the store must be left unchanged by each.
        for name, change in [
            ('schema', lambda p: p.update(schema_version=1)),
            ('contract', lambda p: p.update(continuity='legacy_unanchored')),
            ('flags', lambda p: p.update(gap=0)),
            ('baseline', lambda p: p.update(initial_baseline=False)),
            ('source', lambda p: p.update(source={'dev': 1})),
            ('bounds', lambda p: p.update(earliest_id=None)),
            ('clock', lambda p: p.update(exported_at='now')),
            ('record_keys', lambda p: p['records'][0].update(qname='x')),
            ('record_ip', lambda p: p['records'][0].update(client_ip='192.0.2.300')),
            ('record_scope_v4', lambda p: p['records'][0].update(client_ip='192.0.2.1%1')),
            ('record_rtt', lambda p: p['records'][0].update(response_rtt=-1)),
            ('record_qtype', lambda p: p['records'][0].update(qtype=True)),
            ('record_zone', lambda p: p['records'][0].update(timestamp='2026-01-01T00:00:00Z')),
            ('record_time_text', lambda p: p['records'][0].update(timestamp='yesterday')),
            ('record_range', lambda p: p['records'][0].update(timestamp='1969-12-31 23:59:59')),
            ('order', lambda p: p['records'].reverse()),
            ('anchor', lambda p: p['next_anchor'].update(sha256='0' * 64)),
            ('tail', lambda p: p.update(latest_id=p['latest_id'] + 1)),
            ('unreturned', lambda p: p.update(records=[], next_anchor=None)),
            ('unreported_gap', lambda p: p['records'].pop(5)),
            ('limit', lambda p: p['records'].extend([p['records'][0]] * (201 - len(p['records'])))),
        ]:
            bad = copy.deepcopy(page)
            change(bad)
            admit(bad, now)
            steps[-1]['name'] = name
        add_rows(db, 31, 250, NOW0 - 2)
        page = fetch(now)
        admit(page, now)
        summarise(now)

        add_rows(db, 251, 400, NOW0 + 58)
        now = NOW0 + 60.5
        page = fetch(now)
        bad = copy.deepcopy(page)
        bad['source'] = {'dev': FAKE_DEV + 1, 'ino': FAKE_INO}
        admit(bad, now)
        steps[-1]['name'] = 'source_epoch'
        admit(page, now)  # 350 > 300: the oldest 50 are dropped
        summarise(now)

        add_rows(db, 401, 450, NOW0 + 118)
        db.execute('DELETE FROM dns_logs WHERE dlid BETWEEN 410 AND 419')
        db.commit()
        now = NOW0 + 120.75
        admit(fetch(now), now)  # a reported sequence gap
        now = NOW0 + 180.0
        admit(fetch(now, exported=now + 10), now)  # nothing new, source clock off by 10 s
        summarise(now)

        add_rows(db, 451, 700, NOW0 + 235)
        now = NOW0 + 240.0
        admit(fetch(now), now)  # 200 of 250: a backlog
        summarise(now)
        now = NOW0 + 300.0
        admit(fetch(now), now)
        summarise(now)

        store.reset('cursor_reset', now)
        steps.append({'op': 'reset', 'reason': 'cursor_reset', 'now': now})
        now = NOW0 + 360.0
        admit(fetch(now), now)  # a new baseline after the reset
        summarise(now)

        now = NOW0 + 7 * 86400 + 400
        admit(fetch(now), now)  # every record is past the age limit
        summarise(now)
        db.close()
        store.db.close()

    json.dump({'max_records': MAX_RECORDS, 'max_age': dns_store.MAX_AGE, 'source_label': DNS_SOURCE,
               'steps': steps}, sys.stdout, sort_keys=True, separators=(',', ':'))
    sys.stdout.write('\n')


main()
