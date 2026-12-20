// SPDX-License-Identifier: GPL-3.0-or-later
//! Compiled only into the pinned disposable upstream QEMU test guest.
//! Not a production writer, and never installed by SiliconHelm.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use uefisettings_qemu_guest::driver_sample::{NUMERIC, NUMERIC_OFFSET};
use uefisettings_qemu_guest::{
    require_test_vm, single_response, variable_bytes, BACKEND_HII,
    DRIVER_SAMPLE_VARIABLE, EFIVARFS_HEADER_SIZE,
};

const OFFSET: usize = EFIVARFS_HEADER_SIZE + NUMERIC_OFFSET;

fn fixture_bytes() -> Vec<u8> {
    require_test_vm();
    assert_eq!(fs::read_to_string("/sys/class/dmi/id/sys_vendor").unwrap().trim(), "QEMU");
    let bytes = variable_bytes(DRIVER_SAMPLE_VARIABLE).expect("fixture variable must exist");
    assert!(bytes.len() > OFFSET && bytes.len() <= 65539);
    assert_eq!(bytes[..4], [7, 0, 0, 0]); // Pinned runtime/nonvolatile fixture.
    bytes
}

fn observed() -> (String, Vec<u8>) {
    let first = fixture_bytes();
    let (question, _) = single_response(&["hii", "get", NUMERIC, "--json"], BACKEND_HII);
    assert_eq!(question.name, NUMERIC);
    let again = fixture_bytes();
    assert_eq!(first, again, "fixture changed during read");
    assert_eq!(question.answer, first[OFFSET].to_string(), "backend and storage disagree");
    (question.answer, first)
}

fn transact(expected: u8, proposed: u8, backup_name: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    // Arrange: fixture identity, distinct restricted test values and old value.
    assert!([18, 19].contains(&expected) && [18, 19].contains(&proposed));
    assert_ne!(expected, proposed);
    let (answer, before) = observed();
    if answer != expected.to_string() || before[OFFSET] != expected {
        return None; // No set invocation after a stale expectation.
    }
    let mut backup = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(backup_name).expect("private synthetic backup");
    backup.write_all(&before).expect("write synthetic backup");
    backup.sync_all().expect("sync synthetic backup");
    assert_eq!(fs::read(backup_name).unwrap(), before);
    // Print the synthetic backup before the write; host captures fixture bytes.
    println!("\nSH_FIXTURE_BACKUP {}", hex(&before));
    assert_eq!(observed(), (expected.to_string(), before.clone()), "pre-write drift");
    // Act: use the pinned upstream writer, normal mode, fixture prompt only.
    let value = proposed.to_string();
    let (set, modified) = single_response(&["hii", "set", NUMERIC, &value, "--json"], BACKEND_HII);
    // Assert: one successful response, direct full-store readback, exact delta.
    assert!(modified);
    assert_eq!(set.name, NUMERIC);
    assert_eq!(set.answer, value);
    let (got, after) = observed();
    assert_eq!(got, value);
    let mut wanted = before.clone();
    wanted[OFFSET] = proposed;
    assert_eq!(after, wanted, "unexpected collateral change");
    Some((before, after))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
}

fn report(phase: &str, before: &[u8], after: &[u8]) {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    // ONLY known synthetic DriverSample fixture data. Never emit host firmware.
    println!("\nSH_TX phase={phase} boot={} before={} after={}",
        boot.trim(), hex(before), hex(after));
}

#[test]
fn change_fixture() {
    // Arrange: preceding restoration test left the default of 18.
    let (before, after) = transact(18, 19, "/tmp/sh-change.backup").expect("expected original");
    // Act / Assert: a stale change request must not modify the changed fixture.
    assert!(transact(18, 19, "/tmp/sh-stale.backup").is_none());
    assert!(!std::path::Path::new("/tmp/sh-stale.backup").exists());
    assert_eq!(fixture_bytes(), after);
    println!("\nSH_TX_STALE_REJECTED");
    report("changed", &before, &after);
}

#[test]
fn persist_and_restore() {
    // Arrange: a separate Linux boot must see 19 before restoration.
    // Act / Assert: the guarded transaction changes only this byte to 18.
    let (before, after) = transact(19, 18, "/tmp/sh-restore.backup").expect("expected changed value");
    report("restored", &before, &after);
}

#[test]
fn verify_restored() {
    // Arrange: another boot with the same disposable virtual NVRAM.
    // Act / Assert: read only, then host verifies the complete original store.
    let (answer, bytes) = observed();
    assert_eq!(answer, "18");
    report("verified", &bytes, &bytes);
}
