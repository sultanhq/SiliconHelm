# Configuration design (v0.4.5)

## Scope and safety boundary

No new live HII write path, apply command or raw EFI variable mutation.
Existing unrelated fwupd/runtime controls are unchanged. All assessment results
are informational; even an EFI storage candidate is not a supported write.
Normal discovery never assumes AMI administrator access.

## Evidence and configuration routes

- LinuxBoot provides read-only HII discovery and an existing setter for supported
  runtime variables. Its setter must enforce its own restrictions. It is not
  a substitute for firmware callbacks or a validated recovery mechanism.
- AMI's DRAM Frequency question is callback-marked and its applicability depends
  on SystemAccess; a Linux root session cannot establish the firmware session.
  The pinned upstream shell implementation also does not execute CallBack().
- UEFI HII Config Access / Config Routing and the firmware setup browser are
  boot-services interfaces. Vendor-specific callbacks may require browser state,
  dependent settings and validation. No direct offset patch or assumed access
  bypass is a supported route.
- Other storage candidates still require runtime access, unambiguous storage
  layout, backend validation, appropriate operating range, and recovery evidence.

## Virtual lab

The pinned upstream HII scenario runs its DriverSample read, write and persistence
tests, then two additional guest boots restore the numeric fixture from 243 to 18
and verify that restoration persists. The lab intentionally uses the upstream
guest test harness, not a live SiliconHelm write implementation. Its upstream
tests include restricted-state and negative cases inside disposable firmware.
No physical hardware writes are authorized by success.
The hosted runner probes KVM availability before booting. If KVM is absent or
unusable, the disposable x86_64 normal-boot runner uses TCG software emulation
and a longer per-boot timeout. Both paths must execute the same five guest
boots and assertions; unavailable acceleration never marks a guest test passed.

## Read-only preflight and future apply gate

The current CLI preflight verifies a unique identity, expected stored answer,
corroborated proposed value and conservative configuration classification.
It reports the original observation and unverified restoration/recovery gates.
It never authorizes or executes an apply operation.

Require independently verified hardware/backend compatibility, an exact current
value and unique formset/question identity, supported storage and callback
semantics, a known-safe value, fresh state and explicit confirmation. Refuse
unknown or changing evidence. Record original value and a restoration method,
verify immediately and after reboot. A catalogue snapshot is not an NVRAM backup.
A failed POST can prevent SSH and any software rollback; require verified
physical/out-of-band recovery before any real hardware trial. Avoid multi-variable
transactions until partial failure and recovery are tested.

References:
- https://github.com/linuxboot/uefisettings/tree/2c8449282bc07207b507a07b946e9746243fa103/tests/qemu
- https://github.com/linuxboot/uefisettings/blob/2c8449282bc07207b507a07b946e9746243fa103/README.md
- https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html

## Headless recovery gate (v0.4.7 onward)

See [headless recovery design](headless-recovery.md) and
[issue #7](https://github.com/sultanhq/SiliconHelm/issues/7). Any future new
persistent HII/EFI write path must satisfy those gates, including verified
recovery, boot/drift detection, quarantine and selective restoration.
