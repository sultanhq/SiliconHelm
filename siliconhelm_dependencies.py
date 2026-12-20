# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only dependency investigation. Never used by snapshots, preflight or writes."""
from collections import Counter, defaultdict
import os
import re

import siliconhelm
import siliconhelm_config as config
import siliconhelm_evidence as evidence
import siliconhelm_ifr as ifr
import siliconhelm_native as native
import siliconhelm_snapshot as snapshots

SENSITIVE = re.compile(r'password|passphrase|secret|credential|private key|pin code', re.I)
SYSTEM_ACCESS_GUID = 'E770BB69-BCB4-4D04-9E97-23FF9456FEAC'
MAX_DEPENDENCIES = 256


def sensitive(row):
    q = row['question']
    store = (row.get('direct_native') or {}).get('store') or {}
    return any(SENSITIVE.search(v) for v in (q.get('name'), q.get('help'), store.get('name')) if isinstance(v, str))


def attach_option_maps(rows, forms):
    """Correlate labels only through a unique native ID and full text/native sequence.

    Do not infer numeric encoding from choice order in backend JSON. Text IFR
    labels are coupled to their own numeric option opcodes; require full native
    signature match, exact normalized question name/help and unique labels.
    """
    index = defaultdict(list)
    for f in forms:
        n = f.get('native_candidate')
        if n and f.get('native_match') == 'sequence + option encoding':
            index[evidence.native_identity(n)].append(f)
    counts = evidence.key_counts(rows)
    for row in rows:
        row.pop('dependency_option_map', None)
        q = row['question']
        key = evidence.identity(q)
        n = row.get('direct_native') or {}
        if not key or counts[key] != 1 or n.get('kind') != 'OneOf' or len(index[key]) != 1:
            continue
        f = index[key][0]
        candidate = f['native_candidate']
        if (candidate != n or ifr.normal(f['name']) != ifr.normal(q['name'])
                or ifr.normal(f['help']) != ifr.normal(q.get('help', ''))):
            continue
        signature = native.option_signature(f)
        if not signature or signature != n.get('option_values'):
            continue
        labels = [o['label'] for o in f['options']]
        if any(not v.strip() or '<' in v or '>' in v for v in labels) or len(set(labels)) != len(labels):
            continue
        # Equal values with different labels are ambiguous for label/value joins.
        if len({v[1] for v in signature}) != len(signature):
            continue
        backend_labels = [evidence.answer_parts({'question': {'answer': o}, 'extended_backend': True})[0]
                          for o in q['options']]
        if len(backend_labels) != len(set(backend_labels)) or set(backend_labels) != set(labels):
            continue
        row['dependency_option_map'] = dict(zip(labels, [v[1] for v in signature]))


def evaluate(condition, values):
    """Evaluate decoded postfix on explicit unsigned/Boolean observations.

    Unknown, malformed, unsupported or ill-typed expressions stay unknown;
    no short-circuit inference from unavailable questions, no vendor callbacks.
    """
    if condition.get('status') != 'decoded symbolic expression':
        return None
    stack = []
    try:
        for token in condition['postfix']:
            op = token['op']
            refs = token.get('questions', [])
            if op in ('EQ_ID_VAL', 'EQ_ID_ID', 'EQ_ID_LIST', 'QUESTION_REF1'):
                args = [values.get(ref) for ref in refs]
                if any(type(v) is not int or not 0 <= v < 2**64 for v in args):
                    return None
                if op == 'EQ_ID_VAL':
                    stack.append(args[0] == token['value'])
                elif op == 'EQ_ID_ID':
                    stack.append(args[0] == args[1])
                elif op == 'EQ_ID_LIST':
                    stack.append(args[0] in token['values'])
                else:
                    stack.append(args[0])
            elif op == 'UINT':
                value = token['value']
                if type(value) is not int or not 0 <= value < 2**64:
                    return None
                stack.append(value)
            elif op in ('TRUE', 'FALSE'):
                stack.append(op == 'TRUE')
            elif op == 'NOT':
                value = stack.pop()
                if type(value) is not bool:
                    return None
                stack.append(not value)
            else:
                b, a = stack.pop(), stack.pop()
                if op in ('AND', 'OR'):
                    if type(a) is not bool or type(b) is not bool:
                        return None
                    stack.append(a and b if op == 'AND' else a or b)
                else:
                    if type(a) is not int or type(b) is not int:
                        return None
                    comparisons = {'EQUAL': a == b, 'NOT_EQUAL': a != b,
                                   'GREATER_THAN': a > b, 'GREATER_EQUAL': a >= b,
                                   'LESS_THAN': a < b, 'LESS_EQUAL': a <= b}
                    if op not in comparisons:
                        return None
                    stack.append(comparisons[op])
    except (IndexError, KeyError, TypeError, ValueError):
        return None
    return stack[0] if len(stack) == 1 and type(stack[0]) is bool else None


def access_blocker(row, target, question_id):
    """Recognize explicit backend evidence, not arbitrary unnamed question IDs."""
    n = (target or {}).get('direct_native') or {}
    store = n.get('store') or {}
    _, annotation = evidence.answer_parts(row)
    # Require the same question reference and exact variable identity in the
    # backend's diagnostic. Native store corroboration is separately reported.
    if (re.search(r'question 0x' + format(question_id, 'x') + r'\b', annotation, re.I)
            and ('ValueUnavailable: no EFI variable SystemAccess-' + SYSTEM_ACCESS_GUID).casefold() in annotation.casefold()
            and '0 Administrator, 1 User' in annotation):
        return {'question_id': question_id, 'kind': 'AMI setup-browser SystemAccess unavailable',
                'reported_mapping': {'administrator': 0, 'user': 1},
                'native_store_correlated': store.get('name') == 'SystemAccess'
                    and str(store.get('guid', '')).upper() == SYSTEM_ACCESS_GUID,
                'live_access_level_verified': False}
    return None


def inventory(rows, filters, repeated=None, simulation=None):
    filters = snapshots.normalize_filters(filters)
    counts = evidence.key_counts(rows)
    index = {evidence.identity(r['question']): r for r in rows}
    repeat_counts = evidence.key_counts(repeated or [])
    repeats = {evidence.identity(r['question']): r for r in repeated or []}

    def unique(key):
        if key is None or counts[key] != 1:
            return None
        row = index[key]
        n = row.get('direct_native') or {}
        return row if (row.get('extended_backend') and n.get('identity_unique') is True
                       and evidence.native_identity(n) == key) else None

    def target_for(source, qid):
        n = source.get('direct_native') or {}
        key = evidence.identity(source['question'])
        target = unique((key[0], qid)) if key else None
        tn = (target or {}).get('direct_native') or {}
        return target if target and tn.get('package') == n.get('package') else None

    # Expand recursively from matching questions; cap unique additional IDs
    # and avoid cycles. Never traverse or disclose a sensitive question.
    selected = set()
    pending = []
    for row in rows:
        q = row['question']
        key = evidence.identity(q)
        if any(f in q['name'].casefold() for f in filters) and not sensitive(row) and unique(key):
            pending.append(key)
    seeds = set(pending)
    truncated = False
    visited = set()
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        row = unique(key)
        n = row['direct_native']
        for qid in {qid for c in n.get('condition_expressions', []) for qid in c['question_ids']}:
            target = target_for(row, qid)
            if not target or sensitive(target):
                continue
            dep = (key[0], qid)
            if dep in seeds or dep in selected:
                continue
            if len(selected) >= MAX_DEPENDENCIES:
                truncated = True
                continue
            selected.add(dep)
            pending.append(dep)

    report = snapshots.hidden_inventory(rows, filters, repeated, selected_keys=selected, exclude_sensitive=sensitive)
    items = {item['id']: item for item in report['questions'] if item['id']}

    def item_for(key):
        return items.get(f'{key[0]}:{key[1]}')

    def encoding(key):
        row = unique(key)
        item = item_for(key)
        if row is None or item is None or item['value_state'] != 'repeatable backend-reported value':
            return None
        answer = item['reported_value']
        n = row['direct_native']
        if n.get('kind') == 'Numeric' and re.fullmatch(r'[0-9]{1,20}', answer):
            value = int(answer)
        elif n.get('kind') == 'OneOf':
            mapping = row.get('dependency_option_map')
            other = repeats.get(key)
            if not mapping or repeat_counts[key] != 1 or not other or mapping != other.get('dependency_option_map'):
                return None
            value = mapping.get(answer)
        else:
            return None
        return value if type(value) is int and 0 <= value < 2**64 else None

    results = Counter()
    for item in report['questions']:
        item['scope'] = 'matched question'
        item['encoded_value'] = None
        item['condition_results'] = []
        item['backend_blockers'] = []
        item['storage'] = None
        if not item['id']:
            continue
        guid, qid = item['id'].rsplit(':', 1)
        key = (guid, int(qid))
        row = unique(key)
        if row is None:
            continue
        if key in selected:
            item['scope'] = 'dependency'
        n = row['direct_native']
        store = n.get('store') or {}
        item['storage'] = {k: store.get(k) for k in ('type', 'name', 'guid')}
        item['encoded_value'] = encoding(key)
        values = {}
        for dep in item['dependencies']:
            depid = dep['question_id']
            target = target_for(row, depid)
            blocker = access_blocker(row, target, depid)
            if blocker:
                item['backend_blockers'].append(blocker)
            if not target or sensitive(target):
                continue
            value = encoding((guid, depid))
            if value is not None:
                values[depid] = value
        for condition in item['conditions']:
            outcome = evaluate(condition, values)
            state = 'true' if outcome is True else 'false' if outcome is False else 'unknown'
            results[state] += 1
            item['condition_results'].append({'kind': condition['kind'], 'result': state,
                'missing_question_ids': [qid for qid in condition['question_ids'] if qid not in values]})
    report.update(mode='read-only dependency investigation', simulated_access_level=simulation,
                  live_access_level_verified=False, dependency_questions=len(selected),
                  dependency_expansion_truncated=truncated, condition_result_counts=dict(sorted(results.items())),
                  note='Conditional results use repeatable backend observations or literals, not firmware execution or proof of applicability. Simulation is hypothetical only; no baseline or setting changes.')
    return report


def collect(filters, values=False, simulation=None):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for live dependency discovery')
    if simulation not in (None, 'administrator', 'user'):
        raise ValueError('Unsupported access simulation')
    filters = snapshots.normalize_filters(filters)
    before = snapshots.hardware()
    rows, _ = config.collect_rows(dependency_metadata=True, access_level=simulation)
    repeated = config.collect_rows(dependency_metadata=True, access_level=simulation)[0] if values else None
    if before != snapshots.hardware():
        raise ValueError('Hardware evidence changed during discovery')
    return inventory(rows, filters, repeated, simulation)
