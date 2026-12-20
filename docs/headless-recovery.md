# Headless BIOS management and recovery

Tracking: [issue #7](https://github.com/sultanhq/SiliconHelm/issues/7).

## Direction

Linux CLI/TUI is the primary interface. Separate observed persistent firmware
values, live hardware state, desired values and pending changes. Supported live
controls may take effect immediately; a persistent setting may need a system
reboot (not a service restart). Reapply verified live profiles only through an
explicitly enabled service; never reapply an unverified trial at boot.
Prefer independently validated Linux firmware interfaces. BootNext-based EFI
execution is only a possible fallback; no automated reboot or boot-order
modification is currently implemented. A USB stick and monitor are development
and recovery tools, not normal operational requirements.

## Required state and recovery behaviour (partially implemented in v0.4.8)

- Keep private, versioned semantic snapshots outside firmware: last observed,
  last known good, desired, pending, failed/quarantined, historical and known
  factory defaults if available. Preserve snapshots across CMOS reset and back
  up off-host. Diagnostic exports and raw EFI variables are not restore images.
- Bind observations and plans to board, firmware version, schema and relevant
  CPU/RAM configuration; invalidate mappings after a BIOS or hardware update.
  Missing or ambiguous observations are unknown, not changes.
- On Linux startup compare a fresh complete inventory against known-good and
  approved pending changes. Report external changes and drift; broad
  unexpected changes may indicate a CMOS reset, but cannot prove one. Preserve
  the known-good baseline, record interrupted transactions and flag the
  affected settings; never silently promote or restore.
- Before a future new persistent write: require independently verified identity,
  backend, safe operating range, exact fresh expected value, documented
  restoration method and explicit confirmation with tested recovery access.
  Save original observations and an audit record atomically before applying.
- Verify immediate readback, successful system boot, essential services,
  effective/stored settings and stability before promoting a trial to known-good.
  Failed or unconfirmed trials are quarantined rather than reapplied.
- After a suspected reset, surface a warning and a selective dry-run restore
  plan from the compatible last known-good snapshot. Exclude failed trials,
  ambiguous identities and blocked/high-risk settings. Require fresh
  validation and explicit approval for restore. Never automatically write
  back entire variable blobs or replay a failed configuration.
- Test in fixtures/disposable VMs: manual drift, widespread reset, unavailable
  reads, changed firmware/hardware, restart during transaction, partial failure,
  service health failure, restoration and boot verification.

## Hard limit

Software cannot restore settings if a configuration prevents POST, nor
guarantee that CMOS defaults will allow Linux to boot. A watchdog or power
cycle cannot guarantee recovery. A physical CMOS reset or tested out-of-band
recovery may be necessary. If Linux boots again, detect and offer recovery
rather than automatically restoring potentially dangerous values.

## Proposed sequencing

1. v0.4.7 Linux capability/evidence discovery; no new write primitives.
2. Private semantic snapshots and direct supported Linux reads.
3. Drift/reset detection, history, compatible fingerprints and quarantine.
4. Reversible live controls and boot/service health verification.
5. Recovery/preflight safety gates and selective restoration planning.
6. Only then consider constrained persistent writes, with physical and virtual
   acceptance tests and maintainer review.

Existing separately guarded fwupd and governor functionality is unchanged.
This is a release gate on **new** persistent HII/EFI write support, not a claim
that future recovery or any particular Linux backend is supported today.


## v0.4.8 progress

The scoped semantic observation CLI, immutable labelled files, explicit
operator-confirmed baseline, fresh read-only drift comparison, and conservative
possible-reset advisory are implemented. These report only; the baseline is
not independently health-verified. Missing/unreliable fields remain unknown,
and machine/firmware/DIMM mismatches invalidate comparison. No automatic
startup checker, quarantine of applied settings, boot health validation,
restoration workflow, or new firmware writes are implemented. The release
gate in issue #7 remains open.


## v0.4.9 progress

Nimbus v0.4.8.1 physical read-only validation: hardware identity complete
(including the missing-part-number fallback), 45 scoped observations, 15
comparable and unchanged, 30 unknown; no suspected reset or write eligibility.
The comparison is partial, not a complete BIOS backup.

The opt-in boot timer adds a fresh baseline check and private latest report,
with a value-free journal advisory. Changes, reduction in baseline coverage,
incompatible identity, an interrupted check or missing evidence are surfaced;
stable partial scope is explicitly not health verification. Broad observed
drift is separated from suspected CMOS reset. Service/boot health, transaction
quarantine, interrupted write recovery, selective restore planning and persistent
writes remain unimplemented. Issue #7 stays open.


## v0.4.10 progress

Nimbus v0.4.9 physical service and timer execution passed after manually
installing systemd units around the launcher installation failure. The report
matched 15 observed settings, with 30 unknown and no drift. The timer is
enabled; execution on the next actual reboot is still to be verified.

v0.4.10 fixes the regular-file launcher installation and adds explicit,
separate live runtime baseline/drift observations, checked by the existing
opt-in boot service. Old BIOS baselines are retained. Runtime values are
not persistent firmware evidence, and unsupported or lost fields are not
inferred. Restore and transaction gates in issue #7 remain open.

## v0.4.11 progress

Nimbus v0.4.10 physical validation passed: the installed CLI captured the
separate runtime baseline (24 comparable, one unknown), fresh comparison
reported 24 unchanged and no lost coverage, and the systemd service completed
with 15 persistent BIOS observations unchanged and 30 unknown. No writes.
Automatic invocation on a subsequent actual reboot remains to be verified.

v0.4.11 adds an explicit local Linux health policy and point-in-time boot
observations, with missing evidence failing closed. Service unit state,
manager state, uptime, available root space/RAM and Intel package temperature
are checked against operator-selected scope and thresholds. No implicit
policy or automatic restore; general health_verified stays false.
Application-level probes, sustained stability, transaction quarantine and
selective restore planning remain outstanding under issue #7.

## v0.4.12 progress

Nimbus v0.4.11 physical validation passed: all seven configured health
checks passed, and the manual boot-check service invocation included the
health result alongside 15 unchanged persistent and 24 unchanged runtime
observations. There were no observed changes; 30 persistent and one runtime
observation remain unknown. Automatic execution on an actual reboot remains
untested.

v0.4.12 adds scoped read-only coverage diagnosis and conservative additional
standard numeric observation formats. Newly supported numeric encodings are
not configuration candidates; previous baselines remain untouched. The actual
Nimbus coverage improvement requires physical evidence. Issue #7 remains
open: no new persistent write path, transaction quarantine, or selective
restore is enabled.

## v0.4.13 progress

Nimbus v0.4.12 installed and coverage diagnosis succeeded: all 45 scoped
questions were accounted for, with 15 comparable, 26 reported suppressed,
one unresolved callback, and three unresolved values or applicability.
Hidden settings are first-class inventory targets, not excluded from
discovery merely because firmware hides them.

v0.4.13 adds symbolic enclosing-condition/dependency inspection and opt-in
repeatable backend-reported answers and choices, separate from baseline
comparability and configuration eligibility. Unsupported expressions and
callbacks remain unverified. It does not execute conditions or infer
hardware applicability. No new writes or restoration paths; issue #7
remains open.

## v0.4.14 progress

Nimbus v0.4.13 physical inventory succeeded: all 45 scoped questions had
decoded enclosing-condition metadata, 31 repeatable backend reports (16
suppressed and 15 selectable), 10 suppressed answers withheld for
callback/unsupported flags and four unresolved visibility observations.
The established 15 comparable baseline entries remain unchanged in scope.

The earlier Nimbus runtime diagnostic identified AMI SystemAccess as the
unavailable context behind question 4136; v0.4.13 decoded the corresponding
GrayOutIf dependency for the MSI power limits and one DRAM frequency variant.
This is backend-reported context evidence, not verified administrator access.

v0.4.14 adds bounded dependency expansion, native/text option corroboration,
conservative expression evaluation, and explicitly hypothetical access
simulations. All remain separate from drift, preflight and writes. Issue #7
remains open. Actual Nimbus validation of the new dependency report is pending.
