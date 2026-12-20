# SPDX-License-Identifier: GPL-3.0-or-later
"""Private semantic observations and advisory drift. No firmware write API."""
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import siliconhelm
import siliconhelm_config as config
import siliconhelm_evidence as evidence

ROOT = Path('/var/lib/siliconhelm/recovery')
SCHEMA = 1
MAX_BYTES = 8 * 1024 * 1024
LABEL = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def normalize_filters(filters):
    result = sorted({v.strip().casefold() for v in filters if isinstance(v, str) and v.strip()})
    if not result or len(result) > 32 or any(len(v) > 120 for v in result):
        raise ValueError('Specify 1–32 nonempty setting name filters (max 120 characters each)')
    return result


def known_identity(value):
    """Reject absent and common SMBIOS placeholder identity strings."""
    if not isinstance(value, str):
        return False
    normalized = ' '.join(value.casefold().strip().split())
    return bool(normalized and normalized not in (
        'unknown', 'not specified', 'not available', 'not applicable', 'none',
        'n/a', 'na', 'undefined', 'unspecified', 'other', 'default string',
        'to be filled by o.e.m.', 'to be filled by oem', 'no module installed',
        'empty', '-', '0', '00000000', 'ffffffff',
    ) and not re.fullmatch(r'(?:0x)?(?:0+|f{4,})', normalized)
        and not normalized.startswith(('unknown ', 'not provided', 'not supported')))


def dimm_serial(value):
    """Accept conservative DDR4-style 32-bit serials, not generic placeholders."""
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    if (not re.fullmatch(r'[0-9A-F]{8}', value) or len(set(value)) == 1
            or value in ('12345678', '01234567', '87654321', 'DEADBEEF', 'ABCDEF01', '01020304')):
        return None
    return value


def dimm_identity(rows, machine):
    """Prefer a known model; use a unique machine-scoped serial digest only as fallback."""
    serials = [dimm_serial(row.get('Serial Number')) for row in rows]
    counts = Counter(serial for serial in serials if serial is not None)
    result = []
    required = ('Locator', 'Size', 'Type', 'Manufacturer')
    complete = bool(rows)
    for row, serial in zip(rows, serials):
        dimm = {k: row.get(k) for k in (*required, 'Part Number', 'Rank')}
        base_ok = (all(known_identity(dimm[k]) for k in required)
                   and bool(re.fullmatch(r'[1-9][0-9]* (?:kB|MB|GB|TB)', dimm['Size'], re.I)))
        model_ok = known_identity(dimm['Part Number'])
        if not model_ok and base_ok and machine and serial and counts[serial] == 1:
            # Require additional stable metadata for the narrower serial fallback.
            if re.fullmatch(r'[1-9][0-9]*', dimm['Rank'] or ''):
                dimm['serial_fingerprint'] = hmac.new(
                    machine.encode(), ('siliconhelm-dimm-v1:' + serial).encode(), hashlib.sha256
                ).hexdigest()
                dimm['identity_source'] = 'SMBIOS serial fallback'
                model_ok = True
        complete = complete and base_ok and model_ok
        result.append(dimm)
    if complete:
        complete = len({d['Locator'].strip().casefold() for d in result}) == len(result)
    return sorted(result, key=lambda row: json.dumps(row, sort_keys=True)), complete


def hardware():
    """Firmware/CPU/DIMM identity, excluding volatile values and raw serials."""
    board = siliconhelm.identity()
    raw = siliconhelm.read(siliconhelm.PROC/'cpuinfo') or ''
    models = sorted(set(re.findall(r'^model name\s*:\s*(.+)$', raw, re.M)))
    machine = siliconhelm.read(Path('/etc/machine-id'))
    rows = []
    try:
        rows = siliconhelm.parse_dimms(siliconhelm.checked('/usr/sbin/dmidecode', '-t', 'memory'),
                                     include_incomplete=True, include_serial=True)
    except (siliconhelm.SiliconHelmError, OSError):
        pass
    dimms, dimms_complete = dimm_identity(rows, machine)
    complete = bool(board and all(known_identity(v) for v in board.values())
                    and models and all(known_identity(v) for v in models) and machine and dimms_complete)
    return {'board': board, 'cpu_models': models, 'logical_cpus': os.cpu_count(),
            'dimms': dimms, 'machine_hash': digest(machine) if machine else None,
            'complete': complete}


def numeric_observation(row):
    """Additional inspection-only numeric formats; never used by preflight."""
    if evidence.numeric_bounds(row) is not None:
        return row['question']['answer']
    native = row.get('direct_native') or {}
    encoding = native.get('numeric_encoding')
    flags = row['question'].get('flags')
    native_flags = native.get('flags')
    if (not isinstance(flags, list) or any(f != 'RESET_REQUIRED' for f in flags)
            or type(native_flags) is not int or native_flags not in (0, 0x10)
            or ('RESET_REQUIRED' in flags) != bool(native_flags & 0x10)
            or native.get('visibility') in ('literal suppression candidate', 'literal disabled candidate')
            or (native.get('store') or {}).get('type') not in ('buffer', 'EFI buffer')):
        return None
    if not isinstance(encoding, dict):
        return None
    display, width, lo, hi, step = (encoding.get(k) for k in ('display', 'width', 'min', 'max', 'step'))
    if type(width) is not int or width not in (1, 2, 4, 8) or any(type(x) is not int for x in (lo, hi, step)):
        return None
    bits = 8 * width
    if display == 'signed decimal':
        minimum, maximum = -(1 << (bits-1)), (1 << (bits-1))-1
        pattern, base = r'-?[0-9]{1,20}', 10
    elif display == 'unsigned hexadecimal':
        minimum, maximum = 0, (1 << bits)-1
        # An unprefixed answer could be a decimal backend rendering.
        pattern, base = r'0[xX][0-9a-fA-F]{1,16}', 16
    else:
        return None
    value = row['question']['answer']
    if not (minimum <= lo <= hi <= maximum and 0 <= step < (1 << bits)
            and re.fullmatch(pattern, value)):
        return None
    number = int(value, base)
    return str(number) if lo <= number <= hi and (not step or (number-lo) % step == 0) else None


def observation_reason(row, unique):
    q = row['question']
    native = row.get('direct_native') or {}
    kind = native.get('kind')
    state = row.get('evidence_state', 'unknown')
    if not row.get('extended_backend'):
        return 'extended backend unavailable'
    if not unique:
        return 'missing or ambiguous native identity'
    if kind not in ('OneOf', 'Numeric', 'CheckBox'):
        return 'unsupported native question kind'
    if state != 'selectable candidate':
        return row.get('evidence_reason', 'applicability not corroborated')
    answer, _ = evidence.answer_parts(row)
    if (q['answer'] != answer or not answer.strip() or '<' in answer or '>' in answer
            or answer.casefold().startswith(('unknown', 'unavailable'))):
        return 'stored answer unavailable or annotated'
    if kind == 'Numeric':
        if numeric_observation(row) is None:
            return 'numeric encoding, range or step not corroborated'
    elif answer not in row.get('filtered_options', []):
        return 'stored answer not in corroborated options'
    return 'comparable'


def observe(rows, filters, platform, notes=(), *, coverage=False):
    filters = normalize_filters(filters)
    counts = evidence.key_counts(rows)
    entries = []
    diagnostics = []
    reasons = Counter()
    matched = Counter()
    for r in rows:
        q = r['question']
        hits = [f for f in filters if f in q['name'].casefold()]
        if not hits:
            continue
        matched.update(hits)
        key = evidence.identity(q)
        native = r.get('direct_native') or {}
        state = r.get('evidence_state', 'unknown')
        store = native.get('store') or {}
        unique = bool(key and counts[key] == 1 and native.get('identity_unique') is True
                      and evidence.native_identity(native) == key)
        kind = native.get('kind')
        ident = f'{key[0]}:{key[1]}' if unique else None
        # Never store unknown/free-text fields, passwords or raw variable bytes.
        if re.search(r'password|passphrase|secret|credential|private key|pin code', q['name'], re.I):
            reasons['sensitive field omitted'] += 1
            continue
        reason = observation_reason(r, unique)
        reasons[reason] += 1
        if coverage:
            diagnostics.append({'id': ident, 'name': q['name'], 'state': state,
                                'native_kind': kind, 'storage_type': store.get('type'),
                                'native_visibility': native.get('visibility'),
                                'numeric_display': (native.get('numeric_encoding') or {}).get('display'),
                                'reason': reason, 'comparable': reason == 'comparable'})
        if kind not in ('OneOf', 'Numeric', 'CheckBox'):
            continue
        reliable = reason == 'comparable'
        answer, _ = evidence.answer_parts(r)
        if reliable and kind == 'Numeric':
            answer = numeric_observation(r)
        # Preserve existing schema hashes for ordinary unsigned decimal and enum
        # observations. New numeric formats get their own encoding evidence.
        schema_fields = {'name': q['name'], 'package': native.get('package'),
                         'form': native.get('form_id'), 'kind': kind,
                         'flags': q.get('flags'), 'native_flags': native.get('flags'),
                         'store': {k: store.get(k) for k in ('type', 'guid', 'name', 'size')},
                         'varstore_id': native.get('varstore_id'),
                         'varstore_info_raw': native.get('varstore_info_raw'),
                         'bounds': native.get('numeric_bounds'),
                         'options': native.get('option_values')}
        if kind == 'Numeric' and native.get('numeric_encoding') is not None:
            schema_fields['numeric_encoding'] = native['numeric_encoding']
        schema = digest(schema_fields)
        entries.append({'id': ident, 'name': q['name'],
                        'schema_hash': schema, 'state': state, 'comparable': reliable,
                        'observed': answer if reliable else None,
                        'classification': config.classify(r)['classification']})
    entries.sort(key=lambda r: (r['id'] or '', r['name'], r['schema_hash']))
    result = {'schema': SCHEMA, 'created_utc': now(), 'filters': filters,
            'hardware': platform, 'hardware_fingerprint': digest(platform),
            'matched_counts': {f: matched[f] for f in filters},
            'omitted_count': sum(1 for r in rows if any(f in r['question']['name'].casefold()
                                                       for f in filters)) - len(entries),
            'entries': entries, 'backend_note_count': len(notes), 'write_allowed': False,
            'restore_supported': False}
    if coverage:
        return {'mode': 'read-only BIOS coverage diagnosis', 'filters': filters,
                'hardware_complete': platform.get('complete', False),
                'matched_counts': result['matched_counts'],
                'matched_questions': sum(reasons.values()),
                'comparables': sum(r['comparable'] for r in entries),
                'omitted_count': result['omitted_count'],
                'reason_counts': dict(sorted(reasons.items())),
                'questions': sorted(diagnostics, key=lambda r: (r['id'] or '', r['name'])),
                'backend_note_count': len(notes), 'write_allowed': False, 'restore_supported': False,
                'note': 'No unverified answers, raw variables, snapshots or baseline changes.'}
    return result


def collect(filters, *, coverage=False):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for live snapshot discovery')
    filters = normalize_filters(filters)
    before = hardware()
    rows, notes = config.collect_rows()
    after = hardware()
    if before != after:
        raise ValueError('Hardware evidence changed during discovery; no snapshot created')
    return observe(rows, filters, after, notes, coverage=coverage)


def hidden_inventory(rows, filters, repeated=None, *, selected_keys=None, exclude_sensitive=None):
    """Inspect visibility and dependency evidence independently of drift eligibility.

    Optional values are repeatable *backend reports*, not independently verified
    stored bytes, effective settings, or authorization to change anything.
    """
    filters = normalize_filters(filters)
    counts = evidence.key_counts(rows)
    repeat_counts = evidence.key_counts(repeated or [])
    repeat_map = {evidence.identity(r['question']): r for r in repeated or []}
    index = {evidence.identity(r['question']): r for r in rows}
    sensitive = re.compile(r'password|passphrase|secret|credential|private key|pin code', re.I)

    def unique(row):
        key = evidence.identity(row['question'])
        n = row.get('direct_native') or {}
        return bool(key and counts[key] == 1 and row.get('extended_backend')
                    and n.get('identity_unique') is True and evidence.native_identity(n) == key)

    def display_value(row):
        key = evidence.identity(row['question'])
        other = repeat_map.get(key)
        q = row['question']
        n = row.get('direct_native') or {}
        if not unique(row) or repeat_counts[key] != 1 or not other or not other.get('extended_backend'):
            return None, 'missing or ambiguous repeated identity'
        if (q != other['question'] or n != other.get('direct_native')
                or row.get('evidence_state') != other.get('evidence_state')):
            return None, 'repeated observations disagree'
        if row.get('evidence_state') not in evidence.BLOCKED | {'selectable candidate'}:
            return None, 'visibility evidence unresolved or conflicting'
        flags = q.get('flags')
        if not isinstance(flags, list) or any(f not in ('RESET_REQUIRED', 'READ_ONLY') for f in flags):
            return None, 'callback or unsupported question flags'
        nf = n.get('flags')
        if type(nf) is not int or nf & ~0x11 or ('READ_ONLY' in flags) != bool(nf & 1) or ('RESET_REQUIRED' in flags) != bool(nf & 0x10):
            return None, 'native and backend flags not corroborated'
        if (n.get('store') or {}).get('type') not in ('buffer', 'EFI buffer'):
            return None, 'unsupported storage metadata'
        answer, annotation = evidence.answer_parts(row)
        if annotation and annotation not in ('<suppressed>', '<grayed-out>', '<disabled>'):
            return None, 'ambiguous backend annotation'
        if not answer.strip() or '<' in answer or '>' in answer or answer.casefold().startswith(('unknown', 'unavailable')):
            return None, 'backend answer unavailable'
        if n.get('kind') in ('OneOf', 'CheckBox'):
            labels = [evidence.answer_parts({'question': {'answer': option}, 'extended_backend': True})[0]
                      for option in q['options']]
            if labels.count(answer) != 1:
                return None, 'answer not uniquely present in inclusive options'
        elif n.get('kind') == 'Numeric':
            # Validate only the existing unsigned-decimal bounds, without
            # changing original visibility or reusing the result in preflight.
            bounds = n.get('numeric_bounds')
            if not isinstance(bounds, dict) or not re.fullmatch(r'[0-9]{1,20}', answer):
                return None, 'numeric representation not corroborated'
            lo, hi, step = (bounds.get(k) for k in ('min', 'max', 'step'))
            if any(type(v) is not int for v in (lo, hi, step)) or not 0 <= lo <= int(answer) <= hi or step < 0 or (step and (int(answer)-lo) % step):
                return None, 'numeric answer outside bounds or step'
        else:
            return None, 'unsupported question kind'
        return answer, 'repeatable backend-reported value'

    result = []
    omitted = 0
    for row in rows:
        q = row['question']
        if not (any(f in q['name'].casefold() for f in filters)
                or (selected_keys is not None and evidence.identity(q) in selected_keys)):
            continue
        if sensitive.search(q['name']) or (exclude_sensitive is not None and exclude_sensitive(row)):
            omitted += 1
            continue
        key = evidence.identity(q)
        n = row.get('direct_native') or {}
        valid = unique(row)
        conditions = n.get('condition_expressions', []) if valid else []
        dependencies = []
        for qid in sorted({qid for c in conditions for qid in c['question_ids']}):
            target = index.get((key[0], qid))
            tn = (target.get('direct_native') or {}) if target else {}
            resolved = bool(target and unique(target) and tn.get('package') == n.get('package'))
            # Do not leak sensitive dependency names or their reported answers.
            name = target['question']['name'] if resolved else None
            redact = bool(resolved and exclude_sensitive is not None and exclude_sensitive(target))
            dependencies.append({'question_id': qid, 'name': name if name and not sensitive.search(name) and not redact else None,
                                 'identity': 'unique same-package candidate' if resolved else 'unresolved'})
        value, value_state = display_value(row) if repeated is not None else (None, 'not requested')
        # Advertised enum choices are metadata, not valid/active options.
        # Include only explicitly requested, repeatable, uniquely identified
        # records; callback and hidden items may still advertise choices.
        other = repeat_map.get(key)
        options = None
        if (repeated is not None and valid and repeat_counts[key] == 1 and other
                and other.get('extended_backend') and q == other['question']
                and n == other.get('direct_native') and n.get('kind') in ('OneOf', 'CheckBox')):
            options = q['options']

        result.append({'id': f'{key[0]}:{key[1]}' if valid else None, 'name': q['name'],
                       'visibility': row.get('evidence_state', 'unknown'),
                       'native_visibility': n.get('visibility') if valid else None,
                       'native_kind': n.get('kind') if valid else None,
                       'conditions': conditions, 'dependencies': dependencies,
                       'dependency_status': ('partial or unknown' if not valid or 'condition_expressions' not in n
                                             or any(c['status'] != 'decoded symbolic expression' for c in conditions)
                                             or any(d['identity'] == 'unresolved' for d in dependencies)
                                             else 'decoded enclosing conditions only'),
                       'reported_value': value, 'value_state': value_state,
                       'advertised_options': options,
                       'native_numeric_bounds': n.get('numeric_bounds') if valid else None,
                       'applicability_verified': False, 'write_allowed': False})
    return {'mode': 'read-only hidden setting inventory', 'filters': filters,
            'matched_questions': len(result)+omitted, 'sensitive_omitted': omitted,
            'visibility_counts': dict(sorted(Counter(r['visibility'] for r in result).items())),
            'value_counts': dict(sorted(Counter(r['value_state'] for r in result).items())),
            'questions': sorted(result, key=lambda r: (r['id'] or '', r['name'])),
            'write_allowed': False, 'restore_supported': False,
            'note': 'Symbolic enclosing conditions only; no live expression evaluation, applicability proof or baseline changes. Repeated backend reports are not independent stored-value verification.'}


def collect_hidden(filters, values=False):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for live hidden setting discovery')
    filters = normalize_filters(filters)
    before = hardware()
    rows, _ = config.collect_rows()
    repeated = config.collect_rows()[0] if values else None
    if before != hardware():
        raise ValueError('Hardware evidence changed during discovery')
    return hidden_inventory(rows, filters, repeated)


def validate(snapshot):
    if not isinstance(snapshot, dict) or snapshot.get('schema') != SCHEMA:
        raise ValueError('Unsupported snapshot schema')
    if not isinstance(snapshot.get('entries'), list) or not isinstance(snapshot.get('hardware'), dict):
        raise ValueError('Malformed snapshot')
    if snapshot.get('hardware_fingerprint') != digest(snapshot['hardware']):
        raise ValueError('Snapshot hardware fingerprint mismatch')
    if not isinstance(snapshot.get('filters'), list) or normalize_filters(snapshot['filters']) != snapshot['filters']:
        raise ValueError('Malformed snapshot filters')
    counts = snapshot.get('matched_counts')
    if not isinstance(counts, dict) or set(counts) != set(snapshot['filters']) or any(type(v) is not int or v < 0 for v in counts.values()):
        raise ValueError('Malformed filter counts')
    omitted = snapshot.get('omitted_count')
    if type(omitted) is not int or omitted < 0:
        raise ValueError('Malformed omitted count')
    for entry in snapshot['entries']:
        if (not isinstance(entry, dict) or not isinstance(entry.get('name'), str)
                or not isinstance(entry.get('schema_hash'), str) or type(entry.get('comparable')) is not bool
                or 'id' not in entry or 'observed' not in entry
                or (entry['id'] is not None and not isinstance(entry['id'], str))
                or (not entry['comparable'] and entry['observed'] is not None)
                or (entry['comparable'] and (entry.get('state') != 'selectable candidate'
                        or not isinstance(entry.get('id'), str) or not entry['id'].strip()
                        or not isinstance(entry.get('observed'), str) or not entry['observed'].strip()
                        or '<' in entry['observed'] or '>' in entry['observed']
                        or entry['observed'].casefold().startswith(('unknown', 'unavailable'))))):
            raise ValueError('Malformed observation')
    return snapshot


def diff(before, after):
    a, b = validate(before), validate(after)
    result = {'mode': 'advisory read-only drift', 'write_allowed': False, 'restore_supported': False,
              'changed': [], 'unchanged': 0, 'unknown': [], 'suspected_reset': False}
    if a['filters'] != b['filters']:
        return {**result, 'state': 'incompatible filter scope'}
    if not a['hardware'].get('complete') or not b['hardware'].get('complete'):
        return {**result, 'state': 'incomplete hardware evidence'}
    if a['hardware_fingerprint'] != b['hardware_fingerprint']:
        return {**result, 'state': 'hardware or firmware changed; rediscover'}
    def index(s):
        counts = Counter(x['id'] for x in s['entries'])
        return {x['id']: x for x in s['entries'] if x['id'] and counts[x['id']] == 1}
    ai, bi = index(a), index(b)
    for key in sorted(ai.keys() | bi.keys()):
        old, new = ai.get(key), bi.get(key)
        if not old or not new or old['schema_hash'] != new['schema_hash'] or not (old['comparable'] and new['comparable']):
            result['unknown'].append({'id': key, 'name': (new or old)['name'],
                                      'reason': 'missing, changed schema or uncorroborated observation'})
        elif old['observed'] != new['observed']:
            result['changed'].append({'id': key, 'name': new['name'], 'before': old['observed'], 'after': new['observed']})
        else:
            result['unchanged'] += 1
    result['unidentified_before'] = len(a['entries']) - len(ai)
    result['unidentified_after'] = len(b['entries']) - len(bi)
    result['omitted_before'] = a['omitted_count']
    result['omitted_after'] = b['omitted_count']
    partial = bool(result['unknown'] or result['unidentified_before'] or result['unidentified_after']
                   or a['omitted_count'] or b['omitted_count'] or any(v == 0 for v in a['matched_counts'].values())
                   or a['matched_counts'] != b['matched_counts'])
    total = result['unchanged'] + len(result['changed'])
    # Heuristic only, for broad changes in a fully comparable scope.
    result['suspected_reset'] = not partial and len(result['changed']) >= 5 and len(result['changed']) * 2 >= total
    result['state'] = ('partial comparison' if partial else 'compared') if total else 'no comparable observations'
    result['note'] = 'Broad drift may reflect manual change or CMOS reset; no automatic restore or baseline promotion.'
    return result


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value) or value == 'baseline':
        raise ValueError('Use a snapshot label of 1–64 letters, digits, underscores or hyphens (not baseline)')
    return value


def directory():
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo to access private snapshots')
    # Fixed location; reject links, foreign ownership and writable ancestors.
    for p in reversed((ROOT, *ROOT.parents)):
        if not p.exists():
            p.mkdir(mode=0o700)
        s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise ValueError('Snapshot directory or ancestor is not root-controlled')
    if ROOT.stat().st_mode & 0o077:
        raise ValueError('Snapshot directory must be private (0700)')
    return ROOT


@contextmanager
def recovery_lock(root):
    """Serialize recovery configuration, trial operations and boot checks.

    Directory flock is shared with the existing trial/boot-check lock. No
    new lockfile or lock path; the root-controlled directory is the authority.
    Fail rather than wait if another operation owns the lock.
    """
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        s = os.fstat(stream.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077 or s.st_size > MAX_BYTES:
            raise ValueError('Snapshot file must be private, regular and bounded')
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('Snapshot exceeds size limit')
    return json.loads(raw)


def save_private(path, value, *, replace=False):
    raw = json.dumps(value, indent=2, ensure_ascii=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError('Snapshot exceeds size limit')
    fd, temp = tempfile.mkstemp(prefix='.snapshot-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path)  # Atomic publication, never overwrite a snapshot.
        dfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        Path(temp).unlink(missing_ok=True)


def load(root, name):
    return validate(read_private(root/(label(name)+'.json')))


def baseline_pointer(root):
    try:
        pointer = read_private(root/'baseline.json')
    except FileNotFoundError:
        return None
    if (not isinstance(pointer, dict) or not isinstance(pointer.get('label'), str)
            or not isinstance(pointer.get('snapshot_hash'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', pointer['snapshot_hash'])
            or pointer.get('operator_confirmed') is not True):
        raise ValueError('Malformed baseline pointer')
    label(pointer['label'])
    return pointer


def designate_baseline(root, args):
    with recovery_lock(root):
        if not args.confirm_healthy:
            raise ValueError('Baseline requires explicit --confirm-healthy; no automated health verification')
        name = label(args.label)
        snapshot = load(root, name)
        if (not snapshot['hardware'].get('complete') or not any(r['comparable'] for r in snapshot['entries'])):
            raise ValueError('Cannot designate baseline without hardware identity and comparable observations')
        fresh = diff(snapshot, collect(snapshot['filters']))
        if fresh['changed'] or fresh['unchanged'] != sum(r['comparable'] for r in snapshot['entries']):
            raise ValueError('Baseline no longer matches fresh comparable observations; capture a new snapshot')
        save_private(root/'baseline.json', {'label': name, 'snapshot_hash': digest(snapshot),
                     'confirmed_utc': now(), 'operator_confirmed': True}, replace=True)
        return {'baseline': name, 'health_verified': False, 'operator_confirmed': True, 'write_allowed': False}


def command(args):
    action = args.snapshot_action
    if action == 'coverage':
        return collect(args.name, coverage=True)
    if action == 'hidden':
        return collect_hidden(args.name, args.values)
    if action == 'dependencies':
        import siliconhelm_dependencies
        return siliconhelm_dependencies.collect(args.name, args.values, args.simulate_access_level)
    if action == 'fields':
        import siliconhelm_fields
        return siliconhelm_fields.collect(args.name, args.compare_administrator)
    if action == 'access-paths':
        import siliconhelm_access
        return siliconhelm_access.collect(args.name)
    if action == 'write-readiness':
        import siliconhelm_writeplan as writeplan
        return writeplan.collect(args.name)
    root = directory()
    if action.startswith('numlock-'):
        import siliconhelm_numlock
        return siliconhelm_numlock.command(root, args)
    if action == 'write-preview':
        import siliconhelm_writeplan as writeplan
        return writeplan.preview(root, args.name, args.form_set_guid, args.question_id, args.expect, args.value)
    if action in ('trial-begin', 'trial-observe', 'trial-status', 'trial-quarantine'):
        import siliconhelm_trial
        return siliconhelm_trial.command(root, args)
    if action in ('boot-check', 'boot-status'):
        import siliconhelm_bootcheck
        return siliconhelm_bootcheck.check(root) if action == 'boot-check' else siliconhelm_bootcheck.status(root)
    if action in ('runtime-baseline', 'runtime-drift', 'runtime-observe'):
        import siliconhelm_livebaseline as live
        if action == 'runtime-baseline':
            return live.designate(root, args.confirm_healthy, args.replace)
        if action == 'runtime-drift':
            return {**live.check(root), 'write_allowed': False, 'restore_supported': False}
        return {**live.collect(), 'write_allowed': False, 'restore_supported': False}
    if action in ('health-configure', 'health-check', 'health-policy'):
        import siliconhelm_health as health
        if action == 'health-configure':
            return health.configure(root, args)
        if action == 'health-check':
            return health.check(root)
        return {'policy': health.policy(root), 'write_allowed': False, 'health_verified': False}
    if action == 'capture':
        name = label(args.label)
        current = collect(args.name)
        save_private(root/(name+'.json'), current)
        return {'snapshot': name, 'comparables': sum(r['comparable'] for r in current['entries']),
                'observations': len(current['entries']), 'matched_counts': current['matched_counts'],
                'hardware_complete': current['hardware']['complete'], 'write_allowed': False}
    if action == 'diff':
        return diff(load(root, args.before), load(root, args.after))
    if action == 'baseline':
        return designate_baseline(root, args)
    baseline = baseline_pointer(root)
    if action == 'status':
        return {'snapshots': sorted(p.stem for p in root.glob('*.json') if p.name != 'baseline.json' and not p.name.startswith('.')),
                'baseline': baseline, 'write_allowed': False}
    if action == 'drift':
        if not baseline:
            raise ValueError('No operator-confirmed baseline')
        old = load(root, baseline['label'])
        if digest(old) != baseline.get('snapshot_hash'):
            raise ValueError('Baseline snapshot changed; refuse comparison')
        return diff(old, collect(old['filters']))
    raise ValueError('Unknown snapshot action')
