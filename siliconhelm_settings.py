# SPDX-License-Identifier: GPL-3.0-or-later
"""Curated, read-only catalogue navigation; names are not write identities."""
import re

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


def summary(item):
    variants = item['variants']
    values = list(dict.fromkeys(row['question']['answer'] for row in variants))
    value = values[0] if len(values) == 1 else 'Mixed stored values'
    suffix = f' | {len(variants)} variants' if len(variants) > 1 else ''
    return value + suffix + ' | unverified'


def variant_label(row):
    q = row['question']
    return f"#{row['row']} {q['name'].strip()} | {q['answer']} | {len(q['options'])} options"
