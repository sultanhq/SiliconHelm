# SPDX-License-Identifier: GPL-3.0-or-later
"""Curated, read-only catalogue navigation; names are not write identities."""
import re
import siliconhelm_evidence as evidence

GROUPS = {
    'CPU configuration': (
        ('Active CPU cores', r'active processor cores|active [pe]-cores'),
        ('Hyper-threading', r'hyper-threading'), ('CPU ratio', r'cpu ratio'),
        ('Turbo Boost', r'intel turbo boost|core performance boost'),
        ('Turbo Boost Max 3.0', r'intel turbo boost max technology 3\.0'),
        ('Enhanced Turbo', r'enhanced turbo'), ('Speed Shift', r'intel speed shift technology'),
        ('SpeedStep (EIST)', r'eist|intel speedstep'), ('CPU C-states', r'intel c-state|global c-state control'),
        ('C1E support', r'c1e support'), ('Package C-state limit', r'package c state limit'),
        ('Thermal protection', r'intel adaptive thermal monitor'),
    ),
    'Memory configuration': (
        ('XMP / EXPO', r'extreme memory profile\s*\(xmp\)|xmp|expo'),
        ('DRAM frequency', r'dram frequency'), ('Maximum memory frequency', r'maximum memory frequency'),
        ('Adjusted DRAM frequency (reported)', r'adjusted dram frequency value'),
        ('DRAM reference clock', r'dram reference clock'), ('DRAM gear', r'dram gear type'),
        ('DRAM timing mode', r'dram timing mode'), ('DRAM voltage', r'dram voltage'),
    ),
    'Power and thermal limits': (
        ('Long-duration power limit (PL1)', r'long duration power limit\(w\)(?: \d+w)?'),
        ('Long-duration time window', r'long duration maintained\(s\)(?: \d+s)?'),
        ('Short-duration power limit (PL2)', r'short duration power limit\(w\)(?: \d+w)?'),
        ('CPU current limit', r'cpu current limit\(a\)(?: \d+a)?'),
        ('CPU Lite Load control', r'cpu lite load control'), ('CPU Lite Load', r'cpu lite load(?: mode \d+)?'),
        ('CPU over-temperature protection', r'cpu over temp\. protection(?: \d+°?c)?'),
    ),
    'Cooling': (
        ('CPU fan smart control', r'cpu fan\d+ smart fan control'),
        ('System fan smart control', r'sys fan\d+ smart fan control'),
        ('Fan control mode', r'(?:cpu|sys) fan\d+ (?:control mode|mode)'),
    ),
    'Boot and security': (
        ('Boot mode', r'boot mode select|boot mode'), ('Fast Boot', r'fast boot'),
        ('Secure Boot', r'secure boot'),
    ),
    'Storage and platform': (
        ('SATA mode', r'sata mode'), ('Virtualization', r'intel virtualization tech|svm mode'),
        ('IOMMU / VT-d', r'intel vt-d tech|iommu'), ('Above 4G decoding', r'above 4g memory/crypto currency mining|above 4g decoding'),
        ('Resizable BAR', r're-size bar support|resizable bar'), ('AC power recovery', r'restore after ac power loss'),
        ('Wake on LAN', r'wake on lan(?: enable)?'),
    ),
}


def catalogue(rows):
    """One menu entry per curated alias; preserve all exact matching rows."""
    result = {}
    for group, entries in GROUPS.items():
        items = []
        for label, pattern in entries:
            matches = [row for row in rows if re.fullmatch(pattern, ' '.join(row['question']['name'].split()).casefold())]
            if matches:
                items.append({'label': label, 'variants': matches})
        result[group] = items
    return result


def visible_catalogue(rows, show_advanced=False, hardware=None):
    result=catalogue(rows)
    for group,items in result.items():
        visible=[]
        for item in items:
            all_rows=item['variants']
            if not show_advanced:
                if hardware_note(item['label'],hardware)=='Unsupported by identified CPU':
                    continue
                kept=[r for r in all_rows if r.get('evidence_state')!='suppressed']
                if not kept:
                    continue
                item={**item,'variants':kept,'hidden_count':len(all_rows)-len(kept)}
            visible.append(item)
        result[group]=visible
    return result


def preferred_variant(item):
    variants=item['variants']
    if len(variants)==1:
        return variants[0]
    eligible=[r for r in variants if r.get('evidence_state')=='selectable candidate']
    if len(eligible)==1 and all(r is eligible[0] or r.get('evidence_state') in evidence.BLOCKED for r in variants):
        return eligible[0]
    return None


def stored_value(item):
    values=list(dict.fromkeys(r['question']['answer'] for r in item['variants']))
    return values[0] if len(values)==1 else 'Mixed stored values'


def pending_value(item, proposals):
    values=[proposals[r['row']]['proposed'] for r in item['variants'] if r['row'] in proposals]
    return ', '.join(values) if values else ''


def status(item):
    variants=item['variants']
    if len(variants)>1:
        return f'{len(variants)} variants'
    state=variants[0].get('evidence_state','unknown')
    return '' if state=='unknown' else state


def hardware_context(board, cpuinfo, dimms):
    # Deliberately limited verified profile; do not extrapolate by generation.
    models=set(re.findall(r'^model name\s*:\s*(.+)
    variants = item['variants']
    values = list(dict.fromkeys(row['question']['answer'] for row in variants))
    value = values[0] if len(values) == 1 else 'Mixed stored values'
    suffix = f' | {len(variants)} variants' if len(variants) > 1 else ''
    return value + suffix + ' | unverified'


def variant_label(row):
    q = row['question']
    return f"#{row['row']} {q['name'].strip()} | {q['answer']} | {len(q['options'])} options"
,cpuinfo or '',re.M))
    known=bool(models) and all(re.fullmatch(r'Intel\(R\) Core\(TM\) i3-10100 CPU @ [0-9.]+GHz',m.strip()) for m in models)
    platform=known and (board.get('board_name') or '').strip() in ('H410M-A PRO (MS-7C89)','H410M-A PRO','MS-7C89') and 'micro-star' in (board.get('board_vendor') or '').casefold()
    speeds={d.get('Configured Memory Speed') for d in dimms}
    speed=next(iter(speeds)) if len(speeds)==1 else None
    if not speed or not re.fullmatch(r'[0-9]+ MT/s',speed):
        speed=None
    return {'known_cpu':known,'memory_limit':2666 if platform else None,'memory_speed':speed}


def hardware_note(label,hardware):
    hardware=hardware or {}
    if label=='Turbo Boost Max 3.0' and hardware.get('known_cpu'):
        return 'Unsupported by identified CPU'
    if label in ('DRAM frequency','Maximum memory frequency') and hardware.get('memory_limit'):
        return f"Published platform ceiling: {hardware['memory_limit']} MT/s; not a stability guarantee"
    return ''


def option_note(label,option,hardware):
    limit=(hardware or {}).get('memory_limit')
    if label not in ('DRAM frequency','Maximum memory frequency') or not limit:
        return ''
    m=re.fullmatch(r'(?:DDR4-)?([0-9]+)(?:\s+\([^)]*\))?',option.strip())
    if m and int(m[1])>limit and int(m[1])!=2667:
        return 'Above published platform ceiling'
    return ''


def effective(label,hardware,packages):
    if label in ('DRAM frequency','Maximum memory frequency','Adjusted DRAM frequency (reported)'):
        return (hardware or {}).get('memory_speed') or 'Unavailable'
    key={'Long-duration power limit (PL1)':'long_term','Short-duration power limit (PL2)':'short_term','Long-duration time window':'long_term'}.get(label)
    if key and len(packages)==1:
        limit=next(iter(packages.values())).get('limits',{}).get(key,{})
        field='seconds' if label=='Long-duration time window' else 'watts'
        value=limit.get(field)
        if isinstance(value,(int,float)):
            return f'{value:g} '+('s' if field=='seconds' else 'W')
    return 'Unavailable'


def summary(item):
    variants = item['variants']
    values = list(dict.fromkeys(row['question']['answer'] for row in variants))
    value = values[0] if len(values) == 1 else 'Mixed stored values'
    suffix = f' | {len(variants)} variants' if len(variants) > 1 else ''
    return value + suffix + ' | unverified'


def variant_label(row):
    q = row['question']
    return f"#{row['row']} {q['name'].strip()} | {q['answer']} | {len(q['options'])} options"
