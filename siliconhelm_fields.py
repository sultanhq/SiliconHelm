# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded read-only scalar hypotheses and independent efivarfs comparisons.

No write-open, raw payload export, offset search, variable creation or
authentication. A match with backend data is not independent proof of layout:
the backend may use the very same byte interpretation.
"""
from collections import Counter
import array
import fcntl
import os
import platform
import re
import stat

import siliconhelm
import siliconhelm_access as access
import siliconhelm_config as config
import siliconhelm_dependencies as deps
import siliconhelm_evidence as evidence
import siliconhelm_native as native
import siliconhelm_snapshot as snapshots

MAX_PAYLOAD = 65535   # IFR buffer size is UINT16.
MAX_FIELDS = 512
MAX_STORES = 32
MAX_TOTAL = 1024 * 1024
ERRORS = (OSError, ValueError, siliconhelm.SiliconHelmError)


def unique_pair(rows, repeated):
    counts, other_counts = evidence.key_counts(rows), evidence.key_counts(repeated)
    other = {evidence.identity(r['question']): r for r in repeated}
    result = {}
    for row in rows:
        q = row['question']
        key = evidence.identity(q)
        n = row.get('direct_native') or {}
        second = other.get(key)
        if (key and counts[key] == other_counts[key] == 1 and second
                and row.get('extended_backend') and second.get('extended_backend')
                and n.get('identity_unique') is True and evidence.native_identity(n) == key
                and n == second.get('direct_native')
                and all(q.get(k) == second['question'].get(k) for k in ('name', 'help', 'flags'))
                and not deps.sensitive(row) and not deps.sensitive(second)):
            result[key] = (row, second)
    return result


def layout(n, *, include_digest=True):
    """One declared standard-header interpretation, no probing adjacent bytes."""
    store = n.get('store') or {}
    key = access.store_key(store)
    hint = n.get('scalar_header_hint') or {}
    guid_info = n.get('guid_opcode_inventory')
    width, pos, size = hint.get('width_if_standard'), n.get('varstore_info_raw'), store.get('size')
    if not key or store.get('type') not in ('buffer', 'EFI buffer'):
        return None, 'no exact buffer store identity'
    if not isinstance(guid_info, dict) or guid_info.get('truncated') is not False:
        return None, 'GUID opcode coverage incomplete'
    if any(s.get('guid') in ('malformed', native.BIT_VARSTORE_GUID) for s in guid_info['shapes']):
        return None, 'malformed GUID or bit-store marker; byte interpretation withheld'
    if (n.get('kind') not in ('OneOf', 'Numeric') or type(width) is not int
            or width not in (1, 2, 4, 8) or type(pos) is not int or type(size) is not int
            or not 0 < size <= MAX_PAYLOAD or pos < 0 or pos + width > size):
        return None, 'no bounded standard scalar hypothesis'
    flags = hint.get('flags_raw')
    if (type(flags) is not int or flags & 0xfc not in (0, 0x10, 0x20)
            or width != 1 << (flags & 3) or hint.get('opcode_length') != 14 + 3*width):
        return None, 'unsupported scalar header'
    # The database-relative extraction position may move across boots when
    # unrelated packages are reordered. Keep every other native metadata
    # field, including the actual VarStoreInfo location, in the digest.
    semantic = {k: v for k, v in n.items() if k != 'binary_offset'} if include_digest else None
    return {'store': key[0], 'guid': key[1], 'store_size': size, 'store_type': store['type'],
            'offset_if_standard': pos, 'width_if_standard': width,
            'field_schema_digest': snapshots.digest(semantic) if include_digest else None,
            'vendor_extension_present': bool(n.get('vendor_extension_present')),
            'layout_verified': False}, 'standard scalar hypothesis'


def read_variable(path, size):
    """One bounded read with header and payload together; never return data to CLI."""
    if type(size) is not int or not 0 < size <= MAX_PAYLOAD:
        raise ValueError('Invalid declared payload size')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != size + 4:
            raise ValueError('Variable size or type mismatch')
        data = os.read(fd, size + 5)
        if len(data) != size + 4:
            raise ValueError('Variable read length mismatch')
        attributes = int.from_bytes(data[:4], 'little')
        if not attributes & 4 or attributes & ~sum(access.ATTRIBUTES):
            raise ValueError('Runtime attribute or encoding unsupported')
        try:
            readonly = bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
        except OSError:
            readonly = None
        # Linux x86 FS_IOC_GETFLAGS is _IOR('f', 1, long). It is a
        # metadata query only; never clear immutable or attempt a write-open.
        immutable = None
        if platform.system() == 'Linux' and platform.machine() in ('x86_64', 'i386', 'i686'):
            flags = array.array('l', [0])
            try:
                fcntl.ioctl(fd, 0x80006601 | (flags.itemsize << 16), flags, True)
                immutable = bool(flags[0] & 0x10)
            except OSError:
                pass
        return data, {'attribute_mask': attributes,
                      'nonvolatile': bool(attributes & 1),
                      'runtime_access': True,
                      'authenticated_write_attribute': bool(attributes & (16|32|128)),
                      'filesystem_readonly': readonly, 'immutable_file_flag': immutable,
                      'file_mode_has_write_bit': bool(st.st_mode & 0o222)}
    finally:
        os.close(fd)


def expected_value(item, field):
    if not item or item.get('value_state') != 'repeatable backend-reported value':
        return None
    value = item.get('encoded_value')
    return value if type(value) is int and 0 <= value < 1 << (8*field['width_if_standard']) else None


def inventory(rows, repeated, filters, path, *, simulated=None, target_id=None):
    normal = deps.inventory(rows, filters, repeated)
    pairs = unique_pair(rows, repeated)
    sim_by_id = {}
    sim_pairs = {}
    if simulated is not None:
        a, b = simulated
        sim_pairs = unique_pair(a, b)
        sim_by_id = {q['id']: q for q in deps.inventory(a, filters, b, 'administrator')['questions'] if q['id']}
    index = access.variable_index(path)
    # Count other candidate ranges without reading them or disclosing their
    # names. This is overlap evidence for the declared hypothesis, not a
    # proof that absent overlaps cannot exist (unsupported fields are unknown).
    ranges = {}
    for key, pair in pairs.items():
        field, _ = layout(pair[0]['direct_native'], include_digest=False)
        if field:
            start = field['offset_if_standard']
            ranges.setdefault((field['store'], field['guid']), []).append(
                (key, start, start + field['width_if_standard']))
    cache = {}  # In-memory only. Never serialize variable payloads or digests.
    payload_budget = 0
    items = []
    internal_values = {}
    for item in normal['questions']:
        if target_id is not None and item['id'] != target_id:
            continue
        if len(items) >= MAX_FIELDS:
            raise ValueError('Scope exceeds bounded field investigation; narrow the name filters')
        entry = {'id': item['id'], 'name': item['name'], 'scope': item['scope'],
                 'visibility': item['visibility'], 'field': None, 'store_evidence': None,
                 'normal_reported_value': item['reported_value'], 'administrator_reported_value': None,
                 'comparison': 'no stable native identity', 'reference_context': None,
                 'matching_encoded_value': None, 'write_allowed': False,
                 'offset_verified': False, 'encoding_verified': False,
                 'candidate_dependency_conditions': []}
        items.append(entry)
        if not item['id']:
            continue
        group, qid = item['id'].rsplit(':', 1)
        key = (group, int(qid))
        if key not in pairs:
            continue
        row, second = pairs[key]
        n = row['direct_native']
        field, reason = layout(n)
        entry['guid_opcode_inventory'] = n.get('guid_opcode_inventory')
        entry['guid_opcode_kinds'] = sorted({
            {native.BIT_VARSTORE_GUID: 'EDK II bit-varstore marker',
             native.TIANO_IFR_GUID: 'EDK II Tiano ' + shape.get('semantic', 'extended opcode (subtype not decoded)'),
             native.FRAMEWORK_IFR_GUID: 'EDK II Framework extended opcode (subtype not decoded)'}.get(
                shape['guid'], 'unidentified GUID opcode')
            for shape in (n.get('guid_opcode_inventory') or {}).get('shapes', [])})
        entry['header_hint'] = n.get('scalar_header_hint')
        entry['guid_layout_assessment'] = ('recognized Tiano label shapes only; no layout verification'
            if (n.get('guid_opcode_inventory') or {}).get('all_known_tiano_labels') is True
            else 'unresolved extensions' if n.get('vendor_extension_present')
            else 'no GUID extensions observed')
        entry['field'] = field
        entry['comparison'] = reason
        if field is None:
            continue
        start = field['offset_if_standard']
        end = start + field['width_if_standard']
        entry['other_candidate_range_overlaps'] = sum(
            other_key != key and start < other_end and other_start < end
            for other_key, other_start, other_end in ranges[(field['store'], field['guid'])])
        # A simulated reference must independently match both normal native
        # records and the exact question metadata. It never changes visibility.
        other = sim_pairs.get(key)
        sim = None
        if other and all(r['direct_native'] == n and all(r['question'].get(k) == row['question'].get(k)
                   for k in ('name', 'help', 'flags')) for r in other):
            sim = sim_by_id.get(item['id'])
            if sim:
                entry['administrator_reported_value'] = sim['reported_value']
        ordinary = expected_value(item, field)
        hypothetical = expected_value(sim, field)
        if ordinary is not None and hypothetical is not None and ordinary != hypothetical:
            entry['comparison'] = 'normal and simulated references disagree'
            continue
        reference = ordinary if ordinary is not None else hypothetical
        entry['reference_context'] = ('normal' if ordinary is not None else
                                      'hypothetical administrator' if hypothetical is not None else None)
        # Do not export unidentified raw values, including mismatches. For
        # unresolved dependencies only, scalar observations may be used in a
        # separately labelled hypothetical condition evaluation.
        if reference is None and item['scope'] != 'dependency':
            entry['comparison'] = 'no repeatable encoded backend reference'
            continue
        store_key = (field['store'], field['guid'])
        size = field['store_size']
        if index is None or len(index.get(store_key, [])) != 1:
            entry['comparison'] = 'exact variable absent or ambiguous'
            continue
        if store_key not in cache:
            if len(cache) >= MAX_STORES or payload_budget + size > MAX_TOTAL:
                raise ValueError('Storage investigation budget exceeded; narrow the name filters')
            payload_budget += size
            try:
                first = read_variable(index[store_key][0], size)
                again = read_variable(index[store_key][0], size)
                cache[store_key] = (size, first if first == again else None)
            except ERRORS:
                cache[store_key] = (size, None)
        known_size, result = cache[store_key]
        if known_size != size or result is None:
            entry['comparison'] = 'variable unreadable, changed or size inconsistent'
            continue
        data, meta = result
        entry['store_evidence'] = meta
        entry['write_route_assessment'] = {
            'file_level_barriers_observed': [name for name, blocked in (
                ('read-only filesystem', meta['filesystem_readonly']),
                ('immutable file flag', meta['immutable_file_flag']),
                ('authenticated-write attribute', meta['authenticated_write_attribute']),
                ('no file mode write bit', not meta['file_mode_has_write_bit'])) if blocked is True],
            'hii_config_access_route': 'unverified' if field['store_type'] == 'buffer' else 'not established',
            'firmware_permission_verified': False, 'write_allowed': False}
        offset, width = field['offset_if_standard'], field['width_if_standard']
        value = int.from_bytes(data[4+offset:4+offset+width], 'little')
        if reference is None:
            entry['comparison'] = 'candidate bytes repeatable; no backend reference (value withheld)'
            internal_values[key] = (n['package'], value, False)
        elif value == reference:
            entry['comparison'] = 'repeatable candidate bytes agree with backend reference'
            entry['matching_encoded_value'] = reference  # Already known from backend.
            internal_values[key] = (n['package'], value, True)
        else:
            entry['comparison'] = 'candidate bytes disagree with backend reference (value withheld)'
    lookup = {q['id']: q for q in normal['questions']}
    for entry in items:
        if not entry['id']:
            continue
        original = lookup[entry['id']]
        group, number = entry['id'].rsplit(':', 1)
        pair = pairs.get((group, int(number)))
        if not pair:
            continue
        package = pair[0]['direct_native']['package']
        for cond in original['conditions']:
            if not cond['question_ids']:
                continue
            values = {}
            matched = []
            for ref in cond['question_ids']:
                v = internal_values.get((group, ref))
                if v and v[0] == package:
                    values[ref] = v[1]
                    if v[2]:
                        matched.append(ref)
            outcome = deps.evaluate(cond, values)
            entry['candidate_dependency_conditions'].append({
                'kind': cond['kind'], 'hypothesis': 'true' if outcome is True else 'false' if outcome is False else 'unknown',
                'backend_agreeing_inputs': matched, 'missing_inputs': [ref for ref in cond['question_ids'] if ref not in values],
                'live_verified': False})
    counts = Counter(e['comparison'] for e in items)
    # Count matched distinct locations and nonzero references; aliases and
    # zero coincidences do not count as independent verification.
    agreeing = [e for e in items if e['matching_encoded_value'] is not None]
    locations = {(e['field']['store'], e['field']['guid'], e['field']['offset_if_standard'],
                  e['field']['width_if_standard']) for e in agreeing}
    return {'mode': 'read-only EFI scalar hypothesis comparison', 'filters': normal['filters'],
            'questions': items, 'comparison_counts': dict(sorted(counts.items())),
            'distinct_agreeing_locations': len(locations),
            'nonzero_agreeing_questions': sum(e['matching_encoded_value'] != 0 for e in agreeing),
            'administrator_only_agreements': sum(e['reference_context'] == 'hypothetical administrator' for e in agreeing),
            'simulated_administrator_requested': simulated is not None,
            'dependency_expansion_truncated': normal['dependency_expansion_truncated'],
            'admin_access_verified': False, 'restricted_write_verified': False,
            'layout_verified': False, 'write_allowed': False, 'restore_supported': False,
            'note': ('Candidate locations are standard-header hypotheses, not verified vendor layout. '
                     'Only backend-agreeing scalar values are returned; mismatches and unreferenced '
                     'dependency bytes are withheld. Raw dependency outcomes are hypothetical, not actual visibility. '
                     'A backend may use the same byte interpretation; repeated equal values alone do not prove identity.')}


def provider_evidence():
    """Existing documented Linux provider only; never try a write or infer a mapping."""
    try:
        settings = siliconhelm.fw_settings()
    except ERRORS:
        return {'state': 'no readable fwupd settings catalogue', 'count': 0, 'enum_advertised_count': 0,
                'hii_identity_mapping_verified': False, 'write_allowed': False}
    enum_count = sum((s.get('BiosSettingReadOnly') is False or s.get('BiosSettingReadOnly') == 'false')
                     and isinstance(s.get('BiosSettingPossibleValues'), list)
                     and len(s['BiosSettingPossibleValues']) >= 2
                     and all(isinstance(x, str) for x in s['BiosSettingPossibleValues'])
                     for s in settings)
    return {'state': 'fwupd catalogue readable', 'count': len(settings), 'enum_advertised_count': enum_count,
            'hii_identity_mapping_verified': False, 'write_allowed': False}


def collect(filters, compare_administrator=False):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for EFI field comparison')
    before = snapshots.hardware()
    if not before.get('complete'):
        raise ValueError('Incomplete hardware identity')
    rows, _ = config.collect_rows(dependency_metadata=True)
    repeated, _ = config.collect_rows(dependency_metadata=True)
    simulated = None
    simulation_error = False
    if compare_administrator:
        try:
            simulated = tuple(config.collect_rows(dependency_metadata=True, access_level='administrator')[0]
                              for _ in range(2))
        except ERRORS:
            simulation_error = True
    report = inventory(rows, repeated, filters, siliconhelm.SYS/'firmware/efi/efivars', simulated=simulated)
    provider = provider_evidence()
    if snapshots.hardware() != before:
        raise ValueError('Hardware evidence changed during field investigation')
    return {**report, 'hardware_fingerprint': snapshots.digest(before),
            'administrator_simulated_comparison_requested': compare_administrator,
            'administrator_simulation_unavailable': simulation_error, 'linux_write_provider': provider}


def witness(rows, repeated, filters, path, ident, expected, proposed=None):
    """Normal-mode external trial evidence; no simulated or unresolved targets."""
    report = inventory(rows, repeated, filters, path, target_id=ident)
    entries = report['questions']
    if len(entries) != 1:
        raise ValueError('Exact trial field not in scope')
    item = entries[0]
    meta = item.get('store_evidence') or {}
    if (item['visibility'] != 'selectable candidate' or item['reference_context'] != 'normal'
            or item['normal_reported_value'] != expected or item['matching_encoded_value'] is None
            or meta.get('nonvolatile') is not True or item.get('other_candidate_range_overlaps') != 0):
        raise ValueError('Trial requires a normal-mode agreeing nonvolatile scalar candidate without known range overlaps')
    field = item['field']
    result = {'identity': ident, 'field': field, 'attribute_mask': meta['attribute_mask'],
              'observed_encoded': item['matching_encoded_value'], 'observed_answer': expected,
              'layout_verified': False, 'write_allowed': False}
    if proposed is not None:
        group, qid = ident.rsplit(':', 1)
        a, b = unique_pair(rows, repeated)[(group, int(qid))]
        if a['direct_native']['kind'] == 'Numeric':
            value = int(proposed) if re.fullmatch(r'[0-9]{1,20}', proposed) else None
        else:
            mapping = a.get('dependency_option_map')
            value = mapping.get(proposed) if mapping and mapping == b.get('dependency_option_map') else None
        if (type(value) is not int or not 0 <= value < (1 << (8*field['width_if_standard']))
                or value == result['observed_encoded']):
            raise ValueError('Proposed alternate encoding is not distinct and corroborated')
        result['proposed_encoded'] = value
    return result
