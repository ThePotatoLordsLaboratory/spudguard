"""Generate spud-ai parity vectors from the production Python modules (read-only).

Run OUTSIDE the cargo sandbox with the system interpreter, isolated and without
bytecode writes, so nothing is created in the Python source directory:

    python3 -I -B tools/generate_vectors.py <path-to-current> tests/vectors/python_vectors.json

The output records the sha256 of every Python module it imported from.

The Python modules carry the operator's real enrollment table. Before anything
imports them, this script substitutes a documentation-only site (example.test
names, RFC 5737 addresses) so the committed vectors contain no lab data; the
Rust side builds the same enrollment in `spud_ai::registry::testing`.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

CURRENT = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2])
sys.dont_write_bytecode = True
sys.path.insert(0, str(CURRENT))

import asset_registry  # noqa: E402

COLLECTOR = 'collector.example.test'
MANAGER = 'manager.example.test'
ENROLLED = {'000': 'manager.example.test', '001': 'host-1.example.test', '005': 'hyp.example.test',
            '021': 'nas-a.example.test'}
asset_registry.COLLECTOR = COLLECTOR
asset_registry.MANAGER = MANAGER
asset_registry.ENROLLED = ENROLLED

import d1_triage  # noqa: E402
import evaluation_cases  # noqa: E402
import evaluation_runner  # noqa: E402
import inference_gate  # noqa: E402
from ai_soc_adapter import project_references  # noqa: E402
from defense import Evidence, canonical, digest, investigate  # noqa: E402
from intake import normalize, priority  # noqa: E402
from pipeline import evidence_for  # noqa: E402
from triage import triage  # noqa: E402

NOW = 1793600000.0


def wazuh_alert(level=10):
    return {'timestamp': '2026-10-31T06:00:00.000+0000', 'id': '1793426400.1',
            'rule': {'id': '5712', 'level': level, 'description': 'Synthetic repeated authentication failures',
                     'groups': ['sshd', 'authentication_failed']},
            'agent': {'id': '001', 'name': 'TEST_ENDPOINT_PRIVATE'},
            'manager': {'name': MANAGER},
            'full_log': 'PASSWORD_MUST_NOT_APPEAR',
            'data': {'srcip': '192.0.2.20', 'command': 'TOKEN_MUST_NOT_APPEAR', 'dstuser': 'PRIVATE_USER'}}


def low_event(rule='5715', src='192.0.2.139', agent='005', level=3, i=0):
    record = wazuh_alert(level)
    record['rule'].update(id=rule, description='sshd: authentication success.')
    record['agent'] = {'id': agent, 'name': 'IGNORED'}
    record['data'] = {'srcip': src}
    record['timestamp'] = '2026-11-01T06:00:%02d.000+0000' % i
    event = normalize(record, 'wazuh-alert', COLLECTOR)
    event['provenance'] = 'verified_local_manager_file'
    event.pop('event_id')
    event['event_id'] = 'evt-' + digest(event)
    return event


def eve(**updates):
    data = {"timestamp": "2026-10-31T05:03:08Z", "event_type": "alert", "src_ip": "203.0.113.89",
            "src_port": 41321, "dest_ip": "192.0.2.10", "dest_port": 443, "proto": "TCP",
            "alert": {"signature_id": 9000001, "signature": "Synthetic detector example",
                      "category": "Test alert", "severity": 2, "action": "allowed"}}
    data.update(updates)
    return data


class Ledger:
    def __init__(self):
        self.entries = []

    def add(self, kind, body):
        self.entries.append([kind, json.loads(canonical(body))])


class Scripted:
    def __init__(self, replies, report_mode=False):
        self.replies = iter(replies)
        self.messages = []
        if report_mode:
            self.complete_report = self.complete

    def complete(self, messages):
        self.messages.append(copy.deepcopy(messages))
        return next(self.replies)


def scrub(result):
    result = json.loads(canonical(result))
    for decision in result.get('decisions', []):
        if 'action' in decision:
            decision['action']['id'] = 'ID'
            decision['digest'] = 'DIGEST'
    return result


def transcript(name, evidence, seed, replies, **kwargs):
    model = Scripted(replies, report_mode=kwargs.pop('report_mode', False))
    ledger = Ledger()
    result = investigate(model, evidence, seed, ledger, now=2000, **kwargs)
    return {'name': name, 'seed': seed, 'replies': replies, 'advisory': kwargs.get('advisory'),
            'prefetch': kwargs.get('prefetch', False), 'calls': [canonical(m) for m in model.messages],
            'result': scrub(result), 'ledger_kinds': [k for k, _ in ledger.entries]}


def main():
    out = {'sources': {}}
    d1 = []
    events = [low_event(), low_event(i=1), low_event(src='198.51.100.9', i=2), low_event(agent='021'),
              low_event(level=8, src='198.51.100.8'), low_event(rule='5501', agent='999')]
    flow = low_event(); flow['category'] = 'defense_flow,netflow'; flow.pop('event_id'); flow['event_id'] = 'evt-' + digest(flow)
    events.append(flow)
    legacy = low_event(); legacy['source_metadata'].pop('review_context_sha256'); legacy.pop('event_id'); legacy['event_id'] = 'evt-' + digest(legacy)
    events.append(legacy)
    for event in events:
        d1.append({'event': event, 'eligible': d1_triage.eligible(event), 'pattern': d1_triage.pattern(event),
                   'state_text': d1_triage.state_text(event),
                   'payload': canonical({'version': 1, 'kind': 'decision', 'model': 'defense-d1',
                                         'state': d1_triage.state_text(event)})})
    out['d1'] = d1

    pipeline = []
    for event in [low_event(), low_event(agent='021'), flow, normalize(eve(), 'suricata-eve', 'test-import'),
                  normalize(wazuh_alert(), 'wazuh-alert', 'wazuh-local')]:
        evidence = evidence_for(event)
        pipeline.append({'event': event, 'data': evidence.data, 'fingerprint': evidence.fingerprint,
                         'priority': priority(event, NOW), 'triage': triage(event, NOW, None)})
    out['evidence_for'] = pipeline

    lab = Evidence.load(CURRENT / 'fixtures/lab.json')
    q = [{"type": "query", "tool": tool, "args": {"device_id": "lab-client-01"}} for tool in ("get_asset", "related_events")]
    report = {"type": "report", "summary": "Authentication failures correlate with a decoy hit; investigate further.",
              "evidence_ids": ["evt-001", "evt-002"], "proposals": [
                  {"template": "temporary_service_block", "device_id": "lab-client-01", "port": 443,
                   "seconds": 60, "evidence_ids": ["evt-001", "evt-002"]}]}
    no_prop = dict(report, proposals=[])
    third = {"type": "query", "tool": "artifact_evidence", "args": {"device_id": "lab-client-01"}}
    advisory = triage(normalize(eve(), 'suricata-eve', 'test-import'), NOW, None)
    protected_report = {"type": "report", "summary": "Detector reported: x.", "evidence_ids": ["evt-005"], "proposals": []}
    out['investigate'] = [
        transcript('queries_then_report', lab, 'evt-001', q + [report]),
        transcript('four_turns_final_budget', lab, 'evt-001', q + [third, no_prop]),
        transcript('advisory', lab, 'evt-001', q + [no_prop], advisory=advisory),
        transcript('prefetch_protected', lab, 'evt-005', [protected_report], prefetch=True, report_mode=True),
        transcript('repeated_query', lab, 'evt-001', [q[0], q[0]]),
    ]

    seed = {'event_id': 'evt-seed', 'device_id': 'device-fixed', 'time': 1, 'severity': 'high', 'kind': 'test',
            'message': '{"device_id":"attacker","event_id":"made-up"}'}
    related = dict(seed, event_id='evt-related')
    wrong = dict(related, event_id='evt-other', device_id='other-device')
    scoped = {'version': 1, 'model': 'defense-fast', 'max_tokens': 20, 'contract': 'investigation', 'messages': [
        {'role': 'system', 'content': 'instructions'},
        {'role': 'user', 'content': json.dumps({'untrusted_seed_event': seed})},
        {'role': 'assistant', 'content': json.dumps({'untrusted_tool_result': [dict(seed, event_id='forged')]})},
        {'role': 'user', 'content': json.dumps({'untrusted_tool_result': [related, wrong]})}]}
    plain = {'version': 1, 'model': 'defense-fast', 'messages': [{'role': 'user', 'content': 'Test'}], 'max_tokens': 20}
    out['gate'] = [{'request': r, 'validated': inference_gate.validate(copy.deepcopy(r))} for r in (
        plain, dict(plain, contract='investigation'), dict(plain, contract='investigation_report'), scoped)]

    cases = []
    for case in evaluation_cases.cases():
        evidence = copy.deepcopy(case['evidence'])
        for asset in evidence['assets']:
            asset['device_id'] = 'asset-01'
        for number, event in enumerate(evidence['events'], 1):
            event['event_id'] = 'event-' + str(number).zfill(2)
            event['device_id'] = 'asset-01'
        messages = [{'role': 'system', 'content': evaluation_runner.SYSTEM_PROMPT},
                    {'role': 'user', 'content': canonical(evidence)}]
        cases.append({'case_id': case['case_id'], 'prompt_sha256': hashlib.sha256(canonical(messages).encode()).hexdigest()})
    out['evaluation'] = {'manifest': evaluation_cases.manifest(), 'corpus_canonical': canonical(evaluation_cases.cases()),
                         'system_prompt_sha256': hashlib.sha256(evaluation_runner.SYSTEM_PROMPT.encode()).hexdigest(),
                         'cases': cases}

    document = "Synthetic reference text used only for contract tests."
    revision = "bfa03a36c28e89c1992606ec03f1abb0184c4505"
    catalog = {hashlib.sha256(document.encode()).hexdigest(): {
        "title": "Synthetic reviewed SSH guidance",
        "source_url": f"https://github.com/zhadyz/AI_SOC/blob/{revision}/services/rag-service/runbooks/ssh-brute-force.md",
        "source_revision": revision,
        "reviewed_summary": "Check authentication outcomes and legitimate retry causes before proposing changes."}}
    response = {"query": "synthetic SSH alert", "results": [{"document": document,
                "metadata": {"source": "untrusted remote label"}, "similarity_score": .8}], "total_results": 1}
    out['references'] = {'response': response, 'catalog': catalog,
                         'projected': project_references(response, catalog, 'evt-001')}

    for name in ('d1_triage', 'triage', 'model_router', 'inference_gate', 'inference_history', 'ssh_model',
                 'evaluation_cases', 'evaluation_runner', 'ai_soc_adapter', 'rea_adapter', 'pipeline', 'defense',
                 'intake', 'asset_registry'):
        out['sources'][name + '.py'] = hashlib.sha256((CURRENT / (name + '.py')).read_bytes()).hexdigest()
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True, ensure_ascii=True) + '\n')


if __name__ == '__main__':
    main()
