# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux-side firmware and runtime control discovery."""
from collections import Counter
import re
import uuid

import siliconhelm
import siliconhelm_config as config
import siliconhelm_evidence as evidence

_GUID = r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
_SETUP = re.compile(r'^(?:Setup|CpuSetup|SaSetup|PchSetup|MeSetup|AMITSESetup|HiiDB)$', re.I)
_VARIABLE = re.compile(rf'(.+)-({_GUID})')
_PACKAGE = re.compile(r'intel-rapl(?:-mmio)?:[0-9]+')
_CONSTRAINT = re.compile(r'(constraint_[0-9]+)_name')


def namespace(path):
    """Enumerate names only. No efivar contents, attributes or permissions changed."""
    try:
        entries = list(path.iterdir())
    except OSError:
        return 'unavailable', set()
    names = set()
    for entry in entries:
        match = _VARIABLE.fullmatch(entry.name)
        if match:
            names.add((match[1], str(uuid.UUID(match[2]))))
    return 'listed', names


def _number(path):
    value = siliconhelm.read(path)
    if value is None or not re.fullmatch(r'[0-9]{1,20}', value):
        return None
    return int(value)


def package_limits(base):
    """Expose kernel-reported limits, not BIOS settings or safe power ranges."""
    result = []
    for p in sorted(base.glob('intel-rapl*')):
        if not _PACKAGE.fullmatch(p.name):
            continue
        name = siliconhelm.read(p/'name')
        if not name or not re.fullmatch(r'package-[0-9]+', name):
            continue
        constraints = []
        for field in sorted(p.glob('constraint_*_name')):
            match = _CONSTRAINT.fullmatch(field.name)
            if not match:
                continue
            prefix = match[1]
            constraints.append({
                'id': prefix, 'name': siliconhelm.read(field),
                'power_limit_uw': _number(p/(prefix+'_power_limit_uw')),
                'time_window_us': _number(p/(prefix+'_time_window_us')),
            })
        result.append({'zone': p.name, 'name': name, 'enabled': _number(p/'enabled'),
                       'constraints': constraints})
    return result


def store_presence(row, names, namespace_state):
    """Exact GUID/name evidence; never interpret VarStoreInfo as an offset."""
    native = row.get('direct_native') or {}
    store = native.get('store') or {}
    if native.get('identity_unique') is not True:
        return {'state': 'unverified native identity'}
    # A buffer store can have vendor-controlled routing rather than direct
    # EFI variable semantics. Even matching names cannot establish that route.
    if store.get('type') != 'EFI buffer':
        return {'state': 'not a verified EFI variable storage candidate'}
    name = store.get('name')
    try:
        guid = str(uuid.UUID(store.get('guid')))
    except (ValueError, AttributeError, TypeError):
        return {'state': 'invalid or missing storage identity'}
    if not isinstance(name, str) or not name or not name.isascii() or not name.isprintable() or '/' in name or '\\' in name:
        return {'state': 'invalid or missing storage identity'}
    state = ('namespace unavailable' if namespace_state != 'listed' else
             'exact variable name present' if (name, guid) in names else
             'exact variable name not listed')
    return {'state': state, 'name': name, 'guid': guid,
            'value_read_from_variable': False, 'write_allowed': False}


def question_report(rows, name, names, namespace_state):
    """Keep duplicate answers visible; a matching label is never a write ID."""
    result = []
    for row in rows:
        q = row['question']
        if name.casefold() not in q['name'].casefold():
            continue
        assessment = config.classify(row)
        result.append({
            **assessment, 'backend_answer': q['answer'],
            'reported_options': q['options'],
            'corroborated_options': row.get('filtered_options', []),
            'numeric_bounds': evidence.numeric_bounds(row),
            'runtime_storage': store_presence(row, names, namespace_state),
            'write_allowed': False,
        })
    return result


def collect(name=None):
    sys = siliconhelm.SYS
    efi = sys/'firmware/efi'
    state, names = namespace(efi/'efivars')
    result = {
        'mode': 'read-only Linux runtime discovery',
        'board': siliconhelm.identity(),
        'uefi_boot': efi.is_dir(),
        'efi_namespace': state,
        'setup_like_variable_names': [f'{n}-{g}' for n, g in sorted(names) if _SETUP.fullmatch(n)],
        'firmware_attributes_present': (sys/'class/firmware-attributes').is_dir(),
        'hii_acpi_tables': [n for n in ('QHII', 'HIID') if (sys/'firmware/acpi/tables'/n).is_file()],
        'wmi_device_count': len(list((sys/'bus/wmi/devices').glob('*'))),
        'live': {
            'package_power_limits': package_limits(sys/'class/powercap'),
            'intel_pstate_no_turbo': _number(sys/'devices/system/cpu/intel_pstate/no_turbo'),
            'cpufreq_boost': _number(sys/'devices/system/cpu/cpufreq/boost'),
            'cpu_policies': siliconhelm.policies(),
        },
        'hii': {'state': 'not requested'},
        'write_allowed': False,
        'note': ('Kernel values are live observations, not persistent BIOS settings. '
                 'Variable-name presence does not prove readability, correct field layout or writability. '
                 'No raw EFI variable contents are read by this command; an explicitly requested '
                 'trusted HII backend may read firmware data. No setting changes or reboots are initiated.'),
    }
    if name is not None:
        if not name.strip():
            raise ValueError('A nonempty setting name filter is required')
        try:
            rows, notes = config.collect_rows()
            questions = question_report(rows, name, names, state)
            result['hii'] = {'state': 'observed' if questions else 'no matching questions',
                             'filter': name, 'notes': notes,
                             'counts': dict(Counter(q['runtime_storage']['state'] for q in questions)),
                             'questions': questions}
        except (siliconhelm.SiliconHelmError, OSError, ValueError) as exc:
            result['hii'] = {'state': 'unavailable', 'filter': name, 'error': str(exc)}
    return result
