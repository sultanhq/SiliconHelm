# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify pinned synthetic full-variable backups across three distinct guest boots.

Never use physical firmware reports here. Only the disposable fixture's logs.
"""
import hashlib
from pathlib import Path
import re
import sys
import uuid

OFFSET = 4 + 85  # Pinned DriverSample numeric offset, including efivarfs header.
PHASES = ('changed', 'restored', 'verified')
MARKER = re.compile(r'^SH_TX phase=(\w+) boot=([0-9a-f-]{36}) before=([0-9a-f]+) after=([0-9a-f]+)$', re.M)


def parse(text, phase):
    matches = MARKER.findall(text)
    if len(matches) != 1 or matches[0][0] != phase or not re.search(r'^test result: ok\. 1 passed;', text, re.M):
        raise ValueError('Missing, duplicate or unsuccessful transaction phase')
    _, boot, a, b = matches[0]
    if str(uuid.UUID(boot)) != boot:
        raise ValueError('Invalid boot identity')
    before, after = bytes.fromhex(a), bytes.fromhex(b)
    if not (OFFSET < len(before) == len(after) <= 65539 and
            before[:4] == after[:4] == b'\x07\x00\x00\x00'):
        raise ValueError('Fixture size or attributes changed')
    backups = re.findall(r'^SH_FIXTURE_BACKUP ([0-9a-f]+)$', text, re.M)
    if phase != 'verified':
        if backups != [a]:
            raise ValueError('Original fixture backup missing or differs')
    elif backups:
        raise ValueError('Unexpected backup during read-only verification')
    if phase == 'changed' and text.splitlines().count('SH_TX_STALE_REJECTED') != 1:
        raise ValueError('Stale write was not demonstrably rejected')
    return boot, before, after


def verify(logs):
    if len(logs) != 3:
        raise ValueError('Three fixture boots required')
    observations = [parse(text, phase) for text, phase in zip(logs, PHASES)]
    (a, original, changed), (b, persisted, restored), (c, final_before, final_after) = observations
    desired = bytearray(original)
    desired[OFFSET] = 19
    if (len({a, b, c}) != 3 or original[OFFSET] != 18 or changed != bytes(desired)
            or persisted != changed or restored != original
            or final_before != original or final_after != original):
        raise ValueError('Cross-boot byte identity, persistence or restoration failed')
    return hashlib.sha256(original).hexdigest()


def main(root):
    # The pinned scenario has five preceding boots. Fail on ambiguity rather
    # than accidentally accepting evidence from an older run.
    runs = list(Path(root).glob('*/hii'))
    if len(runs) != 1:
        raise ValueError('Expected exactly one fresh upstream hii run')
    paths = [runs[0]/f'boot{n}.test.log' for n in (6, 7, 8)]
    if any(p.stat().st_size > 4*1024*1024 for p in paths):
        raise ValueError('Unexpected oversized fixture log')
    digest = verify([p.read_text() for p in paths])
    print('SH_LINUX_TRANSACTION_OK restored_sha256='+digest)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: verify_transaction.py UPSTREAM_QEMU_X64')
    main(sys.argv[1])
