# SPDX-License-Identifier: GPL-3.0-or-later
"""Extend the pinned upstream disposable QEMU scenario; never access host EFI."""
from pathlib import Path
import subprocess
import sys

PIN = '2c8449282bc07207b507a07b946e9746243fa103'
PHASES = ('siliconhelm_restore,siliconhelm_restored,'
          'siliconhelm_transaction/change_fixture,'
          'siliconhelm_transaction/persist_and_restore,'
          'siliconhelm_transaction/verify_restored')
TRANSACTION = Path(__file__).with_name('guarded_transaction.rs')


def transaction_output(source):
    # Capture synthetic fixture bytes only for our transaction test, not
    # output from unrelated upstream tests. Refuse an unexpected init layout.
    old = '    "/tests/$test" --test-threads=1 ${filter:+"$filter"} > "$tty" 2>&1'
    if source.count(old) != 1:
        raise ValueError('Unexpected pinned guest init structure')
    return source.replace(old, ('    if [ "$test" = siliconhelm_transaction ]; then\n'
        + old.replace('--test-threads=1', '--test-threads=1 --nocapture') + '\n'
        + '    else\n' + old + '\n    fi'))

RESTORE = '''// SPDX-License-Identifier: GPL-3.0-or-later
use uefisettings_qemu_guest::{single_response, BACKEND_HII};
use uefisettings_qemu_guest::driver_sample::NUMERIC;

#[test]
fn restore_numeric_after_persistence() {
    // Arrange: the preceding upstream persistence boot verified 243.
    let (before, _) = single_response(&["hii", "get", NUMERIC, "--json"], BACKEND_HII);
    assert_eq!(before.answer, "243");
    // Act: restore the known DriverSample default, in this guest only.
    let (restored, modified) = single_response(&["hii", "set", NUMERIC, "18", "--json"], BACKEND_HII);
    // Assert: backend confirms the change and readback.
    assert!(modified);
    assert_eq!(restored.answer, "18");
    let (after, _) = single_response(&["hii", "get", NUMERIC, "--json"], BACKEND_HII);
    assert_eq!(after.answer, "18");
}
'''
VERIFY = '''// SPDX-License-Identifier: GPL-3.0-or-later
use uefisettings_qemu_guest::{single_response, BACKEND_HII};
use uefisettings_qemu_guest::driver_sample::NUMERIC;

#[test]
fn restored_value_survives_reboot() {
    // Arrange: a new guest boot with the same disposable NVRAM.
    // Act: read the restored numeric setting.
    let (got, _) = single_response(&["hii", "get", NUMERIC, "--json"], BACKEND_HII);
    // Assert: the original fixture value survived reboot.
    assert_eq!(got.answer, "18");
}
'''


def prepare(root):
    root=Path(root).resolve()
    if subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()!=PIN:
        raise ValueError('Unexpected upstream revision')
    if subprocess.check_output(['git','-C',str(root),'status','--porcelain'],text=True).strip():
        raise ValueError('Require clean disposable upstream checkout')
    q=root/'tests/qemu'
    scenario=q/'scenarios.tsv'
    old='hii,hii_write,hii_persistence'
    lines=scenario.read_text().splitlines(keepends=True)
    matches=[idx for idx,line in enumerate(lines) if line.startswith('hii\t') and old in line]
    if len(matches)!=1:
        raise ValueError('Unexpected upstream scenario')
    lines[matches[0]]=lines[matches[0]].replace(old,old+','+PHASES)
    cargo=q/'guest/Cargo.toml'
    init=q/'init'
    init_text=transaction_output(init.read_text())
    for name in ('siliconhelm_restore','siliconhelm_restored','siliconhelm_transaction'):
        if (q/'guest/tests'/f'{name}.rs').exists():
            raise ValueError('Unexpected existing lab test')
    for name,source in [('siliconhelm_restore',RESTORE),('siliconhelm_restored',VERIFY),
                        ('siliconhelm_transaction',TRANSACTION.read_text())]:
        (q/'guest/tests'/f'{name}.rs').write_text(source)
        with cargo.open('a') as stream:
            stream.write(f'\n[[test]]\nname = "{name}"\nrequired-features = ["test-vm"]\n')
    scenario.write_text(''.join(lines))
    init.write_text(init_text)


def tcg_runner(source):
    """Change only the x86_64 normal-boot accelerator and guest timeout."""
    original='qemu=(qemu-system-x86_64 -machine q35 -accel kvm -cpu host)'
    replacement='qemu=(qemu-system-x86_64 -machine q35 -accel tcg -cpu max)'
    timeout='timeout --foreground -k 10 120 "${boot_qemu[@]}"'
    if source.count(original)!=1 or source.count(timeout)!=1:
        raise ValueError('Unexpected pinned QEMU runner structure')
    return source.replace(original,replacement).replace(
        timeout,'timeout --foreground -k 10 600 "${boot_qemu[@]}"')


def enable_tcg(root):
    root=Path(root).resolve()
    if subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()!=PIN:
        raise ValueError('Unexpected upstream revision')
    runner=root/'tests/qemu/run.sh'
    # Only modify the disposable upstream checkout; reject other modifications
    # to the runner and require the already-prepared restoration scenario.
    original=subprocess.check_output(['git','-C',str(root),'show','HEAD:tests/qemu/run.sh'],text=True)
    if runner.read_text()!=original:
        raise ValueError('Unexpected modifications to upstream QEMU runner')
    scenario=(root/'tests/qemu/scenarios.tsv').read_text()
    if 'hii,hii_write,hii_persistence,'+PHASES not in scenario:
        raise ValueError('Prepare disposable restoration scenario first')
    runner.write_text(tcg_runner(original))


if __name__=='__main__':
    if len(sys.argv)==2:
        prepare(sys.argv[1])
    elif len(sys.argv)==3 and sys.argv[2]=='--tcg':
        enable_tcg(sys.argv[1])
    else:
        raise SystemExit('usage: python3 lab/prepare.py DISPOSABLE_UPSTREAM_CHECKOUT [--tcg]')
