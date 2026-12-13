"""Write what the gate sends its model server for a few verdict reviews (offline, read-only).

The gate program is the owner's own code and is not in this repository. Give its path:

    python3 -I -B tools/generate_gate_review_vectors.py <path-to-inference_gate.py> \
        tests/vectors/gate_review_vectors.json

Nothing is called: the script loads the gate's file as a module and runs its own `validate`
on made-up requests, which builds the body the gate would send (messages, settings and the
verdict schema read from the event ids in the messages). No network, no model, no host.
`spud_ai::inference::gate_request` must build the same body byte for byte; its tests read the
file written here. Each body is kept as compact JSON text so the order of its members is kept
too: the model server builds its grammar from the schema in that order.

Everything in the samples is made up (example ids, a documentation address).
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

GATE = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2])
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location('gate_under_test', GATE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

MODEL = 'defense-security'
SYSTEM = 'System line (the schema does not depend on it).'
SEED_MEMBERS = ('event_id', 'device_id', 'time', 'severity', 'kind', 'message')
PLAIN = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def plain(text):
    return type(text) is str and 1 <= len(text) <= 120 and set(text) <= PLAIN


def user_message(request, seed_id):
    """The manager's user message (spud-ai `gate_user_message`): the seed event as the
    request's evidence holds it when the gate can read it as it is, otherwise placeholders."""
    seed = None
    try:
        events = json.loads(request)['evidence']['events']
        found = [e for e in events if type(e) is dict and e.get('event_id') == seed_id]
        if found and set(found[0]) == set(SEED_MEMBERS) and plain(seed_id) and plain(found[0]['device_id']):
            seed = found[0]
    except (ValueError, KeyError, TypeError):
        seed = None
    if seed is None:
        seed = {'event_id': seed_id, 'device_id': 'reviewed-device', 'time': 'see-request',
                'severity': 'see-request', 'kind': 'see-request', 'message': 'see-request'}
    return canonical({'untrusted_seed_event': seed, 'untrusted_review_request': request})


def event(event_id, device='guest-01', kind='endpoint_alert', message='sshd: Accepted publickey for backup from 192.0.2.10'):
    return {'event_id': event_id, 'device_id': device, 'time': 1800000000, 'severity': 'high', 'kind': kind,
            'message': message}


def request(schema, events):
    return canonical({'schema': schema, 'instruction': 'Review the untrusted evidence.',
                      'evidence': {'events': events}})


V1 = 'spudguard.offline-review.v1'
V2 = 'spudguard.offline-review.v2'
TWO = [event('evt-seed-1'), event('evt-ctx-2', kind='host_context', message='host context')]


def ev2_messages(request_text):
    """The manager's messages for an evidence version 2 request (spud-ai
    `evidence_v2::review_messages_for`): the seed item beside the shown request, which keeps
    machine, not_shown and the ids and kinds of the items; the other items moved into a third
    message as `untrusted_tool_result`."""
    request = json.loads(request_text)
    doc = request['evidence']
    shown = {'schema': request['schema'], 'instruction': request['instruction'],
             'evidence': {'evidence_version': 2, 'machine': doc['machine'], 'not_shown': doc['not_shown'],
                          'items': [{'event_id': i['event_id'], 'kind': i['kind']} for i in doc['items']]}}
    out = [{'role': 'user', 'content': canonical({'untrusted_review_request': canonical(shown),
                                                  'untrusted_seed_event': doc['items'][0]})}]
    if len(doc['items']) > 1:
        out.append({'role': 'user', 'content': canonical({'untrusted_tool_result': doc['items'][1:]})})
    return out


def ev2_document(with_context=True):
    """A made-up evidence version 2 document: a routine sudo with its case members, what is
    normal there, how earlier cases ended and what the rules decided."""
    head = {'device_id': 'asset-104', 'time': '2026-11-02T07:15:04Z', 'severity': 'low'}

    def item(event_id, kind, message):
        return dict(head, event_id=event_id, kind=kind, message=canonical(message))
    seed = item('evt-' + '3f' * 32, 'privilege_change', {
        'rule': {'groups': ['sudo'], 'id': '5402', 'level': 3, 'says': 'Sudo was used to run a command as root.'},
        'untrusted': {'account': 'robin', 'command': '/usr/bin/apt-get update', 'cwd': '/srv/build',
                      'line': 'robin : TTY=pts/1 ; PWD=/srv/build ; USER=root ; COMMAND=/usr/bin/apt-get update',
                      'run_as': 'root', 'tty': 'pts/1'},
        'what': {'outcome': 'command_run', 'program': 'sudo', 'source': 'journal', 'writer_verified': True}})
    context = [
        ('case_members', {'count': 3, 'first': '07:15:04Z', 'last': '07:15:09Z', 'members': [
            {'at': '+0s', 'part': 'command', 'rule': '5402'},
            {'at': '+0s', 'part': 'session opened', 'rule': '5501'},
            {'at': '+5s', 'part': 'session closed', 'rule': '5502'}]}),
        ('baseline_context', {'announced': None, 'each_part': {'account': {'first': '2026-09-20', 'seen': 1290}},
                              'near_binding': {'differs': ['command'], 'kind': 'admin_sudo',
                                               'matched': ['machine', 'account', 'run_as']},
                              'same_combination': {'first': '2026-10-03', 'hours_utc': [6, 7], 'last': '2026-11-01',
                                                   'routine': 0, 'seen': 41}}),
        ('history_context', {'model': {}, 'owner_agreed': 3, 'owner_disagreed': 0, 'reopened': 0, 'same_kind_here': 41,
                             'stayed_open': 2, 'window_days': 90, 'would_close': {'repeat_of_closed': 39}}),
        ('rules_context', {'actions': 'none', 'class': 'repeat_of_closed', 'closing': 'would_close',
                           'first_appearance': False, 'never_close': []}),
    ] if with_context else []
    items = [seed] + [item('E%d' % (n + 2), kind, message) for n, (kind, message) in enumerate(context)]
    return {'evidence_version': 2,
            'machine': {'containment_eligible': False, 'name': 'build-07', 'protected': False, 'role': 'server'},
            'not_shown': [{'layer': 'network_context', 'why': 'not_kept'}], 'items': items}


def ev2_request(doc):
    return canonical({'schema': V2, 'instruction': 'Review the untrusted evidence.', 'evidence': doc})


def sample(name, contract, request_text, seed_id, extra=(), layout=None):
    if layout == 'ev2':
        messages = [{'role': 'system', 'content': SYSTEM}] + ev2_messages(request_text)
    else:
        messages = [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user_message(request_text, seed_id)}]
    messages.extend(extra)
    # The manager's envelope to the gate, as `ProfileGate::request` writes it (canonical JSON).
    envelope = canonical({'version': 1, 'messages': messages, 'model': MODEL, 'max_tokens': 640,
                          'contract': contract})
    out = {'name': name, 'contract': contract, 'request': request_text, 'seed_id': seed_id,
           'messages': json.loads(envelope)['messages']}
    if layout:
        out['layout'] = layout
    try:
        body = gate.validate(gate.parse(envelope))
        out['body'] = json.dumps(body, separators=(',', ':'), ensure_ascii=True)
    except gate.GateRejected as exc:
        out['refused'] = str(exc)
    return out


tool = [event('evt-tool-%d' % i) for i in range(3)] + [event('evt-other', device='guest-02'), event('evt-tool-0')]
many = [event('evt-many-%02d' % i) for i in range(21)]
samples = [
    sample('v1_seed_in_request', 'verdict', request(V1, TWO), 'evt-seed-1'),
    sample('v2_seed_in_request', 'verdict_v2', request(V2, TWO), 'evt-seed-1'),
    sample('v1_seed_not_in_request', 'verdict', request(V1, TWO), 'evt-missing-9'),
    sample('v2_seed_not_in_request', 'verdict_v2', request(V2, []), 'evt-missing-9'),
    sample('v1_seed_id_of_another_form', 'verdict', request(V1, [event('evt.dot')]), 'evt.dot'),
    sample('v2_seed_id_of_another_form', 'verdict_v2', request(V2, [event('evt.dot')]), 'evt.dot'),
    sample('v2_tool_results_widen_the_scope', 'verdict_v2', request(V2, TWO), 'evt-seed-1', [
        {'role': 'assistant', 'content': '{"type":"query"}'},
        {'role': 'user', 'content': canonical({'untrusted_tool_result': tool})},
    ]),
    sample('v1_more_than_twenty_ids', 'verdict', request(V1, TWO), 'evt-seed-1', [
        {'role': 'user', 'content': canonical({'untrusted_tool_result': many})},
    ]),
    # Evidence version 2: three messages, the citation list read from the seed and the third.
    sample('ev2_three_messages', 'verdict_v2', ev2_request(ev2_document()), 'evt-' + '3f' * 32, layout='ev2'),
    sample('ev2_seed_only', 'verdict_v2', ev2_request(ev2_document(False)), 'evt-' + '3f' * 32, layout='ev2'),
]

OUT.write_text(json.dumps({'gate_sha256': hashlib.sha256(GATE.read_bytes()).hexdigest(), 'samples': samples},
                          indent=1, sort_keys=True) + '\n')
