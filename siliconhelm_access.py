# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoped Linux access-path evidence, not firmware authentication or write probing."""
import os
import re
import stat
import uuid

import siliconhelm
import siliconhelm_config as config
import siliconhelm_dependencies as deps
import siliconhelm_evidence as evidence
import siliconhelm_snapshot as snapshots

# Only metadata, no EFI payload or write-open. See docs.kernel.org/filesystems/efivarfs.html.
ATTRIBUTES = {1: 'nonvolatile', 2: 'boot_service_access', 4: 'runtime_access',
              8: 'hardware_error_record', 16: 'authenticated_write',
              32: 'time_based_authenticated_write', 64: 'append_write',
              128: 'enhanced_authenticated_access'}


def store_key(store):
    name = store.get('name')
    if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name)
            or name in ('.', '..') or deps.SENSITIVE.search(name)):
        return None
    try:
        return name, str(uuid.UUID(store.get('guid')))
    except (TypeError, ValueError, AttributeError):
        return None


def variable_index(path):
    try:
        entries = list(path.iterdir())
    except OSError:
        return None
    result = {}
    for p in entries:
        if len(p.name) < 38 or p.name[-37] != '-':
            continue
        key = store_key({'name': p.name[:-37], 'guid': p.name[-36:]})
        if key:
            result.setdefault(key, []).append(p)
    return result


def header(path):
    """Read exactly four attribute bytes via an O_RDONLY descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('not a regular variable entry')
        data = os.read(fd, 4)
        if len(data) != 4:
            raise ValueError('short attribute header')
        flags = int.from_bytes(data, 'little')
        return {'attribute_mask': flags,
                'attributes': {name: bool(flags & bit) for bit, name in ATTRIBUTES.items()},
                'unknown_attribute_bits': flags & ~sum(ATTRIBUTES),
                'reported_payload_size': st.st_size - 4 if st.st_size >= 4 else None,
                'file_mode_has_write_bit': bool(st.st_mode & 0o222)}
    finally:
        os.close(fd)


def storage_evidence(store, index):
    key = store_key(store)
    result = {'type': store.get('type'), 'name': key[0] if key else None,
              'guid': key[1] if key else None, 'declared_size': store.get('size'),
              'state': 'unsupported or unnamed store', 'attributes': None,
              'declared_attribute_mask': store.get('attribute_mask'),
              'persistent_attribute_observed': None, 'runtime_attribute_observed': None,
              'write_verified': False, 'payload_read': False}
    if not key or store.get('type') not in ('buffer', 'EFI buffer'):
        return result
    if index is None:
        return {**result, 'state': 'EFI namespace unavailable'}
    paths = index.get(key, [])
    if len(paths) != 1:
        return {**result, 'state': 'exact variable name not listed' if not paths else 'ambiguous variable identity'}
    try:
        meta = header(paths[0])
    except (OSError, ValueError):
        return {**result, 'state': 'exact variable listed; attribute header unreadable'}
    return {**result, 'state': 'exact variable attribute header readable',
            'header': meta, 'attributes': meta['attributes'],
            'persistent_attribute_observed': meta['attributes']['nonvolatile'],
            'runtime_attribute_observed': meta['attributes']['runtime_access'],
            'declared_attributes_match': (store['attribute_mask'] == meta['attribute_mask']
                                          if type(store.get('attribute_mask')) is int else None),
            'declared_size_matches': (store.get('size') == meta['reported_payload_size']
                                      if type(store.get('size')) is int
                                      and meta['reported_payload_size'] is not None else None)}


def field_evidence(native):
    """Report raw IFR location and standard width metadata; never calculate a live field address."""
    store = native.get('store') or {}
    raw = native.get('varstore_info_raw')
    width = native.get('standard_width_candidate')
    return {'varstore_id': native.get('varstore_id'), 'varstore_info_raw': raw,
            'standard_width_candidate_bytes': width,
            'within_declared_size_if_byte_offset': (
                0 <= raw and raw + width <= store['size']
                if store.get('type') in ('buffer', 'EFI buffer') and
                type(raw) is int and type(width) is int and type(store.get('size')) is int else None),
            'vendor_extension_present': native.get('vendor_extension_present'),
            'offset_verified': False, 'encoding_verified': False,
            'native_numeric_bounds': native.get('numeric_bounds')}


def inventory(rows, repeated, filters, path):
    report = deps.inventory(rows, filters, repeated)
    counts = evidence.key_counts(rows)
    repeat_counts = evidence.key_counts(repeated)
    by_id = {evidence.identity(r['question']): r for r in rows}
    again = {evidence.identity(r['question']): r for r in repeated}
    index = variable_index(path)
    stores = {}
    items = []
    for item in report['questions']:
        ident = item['id']
        if not ident:
            items.append({**item, 'field': None, 'storage_probe': None,
                          'storage_route': 'unverified identity', 'hypothetical_access_conditions': []})
            continue
        guid, number = ident.rsplit(':', 1)
        key = (guid, int(number))
        row = by_id[key]
        n = row.get('direct_native') or {}
        store = n.get('store') or {}
        other = again.get(key)
        # Require exact repeated native metadata before probing storage.
        stable = (counts[key] == repeat_counts[key] == 1 and other
                  and other.get('extended_backend') and n == other.get('direct_native')
                  and row['question'].get('name') == other['question'].get('name')
                  and row['question'].get('help') == other['question'].get('help')
                  and not deps.sensitive(other))
        probe = None
        if stable:
            store_id = snapshots.digest(store)
            if store_id not in stores:
                stores[store_id] = storage_evidence(store, index)
            probe = stores[store_id]
        route = ('HII ConfigAccess routing not established' if store.get('type') == 'buffer' else
                 'EFI variable route candidate; semantics unverified' if store.get('type') == 'EFI buffer' else
                 'no established Linux storage route')
        # Separate explicitly hypothetical expression results from live ones.
        # Only exact, native-correlated AMI diagnostic mappings are used; other
        # missing dependency inputs remain unknown, never filled by privilege guesses.
        hypotheses = []
        for blocker in item['backend_blockers']:
            if not blocker['native_store_correlated']:
                continue
            qid = blocker['question_id']
            for cond in item['conditions']:
                if cond['question_ids'] != [qid]:
                    continue
                outcomes = {}
                for role, value in blocker['reported_mapping'].items():
                    outcome = deps.evaluate(cond, {qid: value})
                    outcomes[role] = 'true' if outcome is True else 'false' if outcome is False else 'unknown'
                hypotheses.append({'question_id': qid, 'kind': cond['kind'],
                                   'assumed_access_result': outcomes, 'live_verified': False})
        items.append({**item, 'field': field_evidence(n) if stable else None,
                      'storage_probe': probe, 'storage_route': route,
                      'hypothetical_access_conditions': hypotheses})
    return {**report, 'mode': 'read-only Linux firmware access-path investigation',
            'efi_namespace': 'listed' if index is not None else 'unavailable',
            'admin_access_verified': False, 'restricted_write_verified': False,
            'reboot_persistence_verified': False, 'questions': items,
            'storage_probes': len(stores), 'write_allowed': False,
            'note': ('Attribute headers, IFR hints and repeated backend observations only. '
                     'No variable payload exported, no write-open, no authentication, no field offset assumption. '
                     'A nonvolatile attribute describes storage intent, not verified reboot persistence; '
                     'a matching buffer name does not prove HII routing.')}


def collect(filters):
    if os.geteuid() != 0:
        raise siliconhelm.SiliconHelmError('Run with sudo for access-path investigation')
    before = snapshots.hardware()
    rows, _ = config.collect_rows(dependency_metadata=True)
    repeated, _ = config.collect_rows(dependency_metadata=True)
    result = inventory(rows, repeated, filters, siliconhelm.SYS/'firmware/efi/efivars')
    if before != snapshots.hardware():
        raise ValueError('Hardware evidence changed during investigation')
    return {**result, 'hardware_complete': before.get('complete', False),
            'hardware_fingerprint': snapshots.digest(before),
            'linux_interface_evidence': {
                'uefi_boot': (siliconhelm.SYS/'firmware/efi').is_dir(),
                'firmware_attributes_present': (siliconhelm.SYS/'class/firmware-attributes').is_dir(),
                'hii_acpi_tables': [name for name in ('QHII', 'HIID')
                                   if (siliconhelm.SYS/'firmware/acpi/tables'/name).is_file()],
                'protocol_route_verified': False}}
