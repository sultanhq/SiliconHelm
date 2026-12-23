# SiliconHelm

[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)

SiliconHelm is a Linux terminal interface for hardware monitoring and UEFI firmware inspection, designed for headless servers, homelabs and desktop systems.

**Version 0.4.26 — development preview.** Independent of motherboard vendors; no proprietary utilities are included. Hardware support depends on the firmware, Linux kernel and installed drivers. Python 3.9+ and curses; no third-party Python packages.

## Install

Review the source before installing with administrative privileges. From a checkout on Linux:

```sh
python3 -m unittest discover -v
sudo ./install.sh
siliconhelm --version
siliconhelm
```

Run `sudo siliconhelm` only when you need privileged hardware discovery or supported administrative controls. The TUI requires a real terminal (at least 55×12; 120×35 recommended) or SSH with a PTY. CLI commands include `siliconhelm status`, `siliconhelm watch`, and `siliconhelm bios probe`.

## Features

- Live CPU and memory history, utilisation and frequency per logical CPU, swap, I/O wait and pressure.
- CPU package temperature, RAPL energy-derived power and exposed power constraints when available.
- Memory configuration and SPD data using optional system utilities.
- Sensor readings and temperature min/max/mean; Linux hwmon driver, fan, voltage and PWM inventory. Drivers are never loaded automatically.
- Automatic read-only HII discovery via a separately installed, trusted `/usr/local/bin/uefisettings` backend. Optional AMI export and fwupd settings on supported platforms.
- Searchable BIOS questions and IFR forms, duplicate preservation, stored values, option encodings, numeric ranges and experimental native metadata. Native candidates are matched by package/form-set and opcode sequence, with additional option-encoding checks; duplicate or zero native question IDs are withheld. They are not verified write identities.
- Interactive, read-only firmware option and fan curve previews, review and private diagnostic snapshots.

## Navigation

| Key | Action |
| --- | --- |
| 1–9 | Overview, Memory, CPU/Power, Sensors, BIOS (fwupd), AMI, Backends, Settings, IFR |
| Arrows / PgUp / PgDn | Navigate |
| Enter | Open category / preview Settings value; inspect in other tabs |
| i | Inspect simplified Settings value and evidence |
| u | Toggle advanced visibility in simplified Settings |
| / | Filter |
| a | Toggle simplified Settings and raw HII catalogue (tab 8) |
| c | Cycle HII categories in raw mode |
| p | Preview an enumerated firmware option in Settings or raw HII |
| f | Fan curve preview in Sensors or HII |
| v | Review proposals |
| x | Discard proposals |
| b | Save private diagnostic snapshot |
| r / R | Refresh / reset monitoring history |
| q | Quit |

The main dashboard samples approximately every second. Modal screens and synchronous backend calls can pause monitoring. The 60-sample history is in memory only.

## v0.4.4 evidence-aware configuration preview

The settings browser now uses Enter for preview selection, i for inspection,
u to show advanced settings and a to access the backend's raw catalogue.
Wide terminals display a contextual help panel with stored, pending and
available effective values. Narrow terminals retain a compact table.

The extended LinuxBoot adapter probes `hii list-questions --help` and, when
`--include` is advertised, compares the default JSON with a separate
`--include grayed-out,suppressed,disabled` read. Only unique GUID/question-ID
matches with agreeing name, help, flags and answer qualify for filtered
option evidence. Reads are not atomic. Legacy backends and offline exports
retain unknown applicability. Suppressed rows are omitted from the curated
menu when the backend explicitly reports that state; raw/advanced views
remain accessible. Unknown variants are not silently resolved. Numeric
previews require a unique native match and a supported unsigned decimal
range; signed/vendor encodings and unavailable values remain inspection-only.
No HII/fan writes have been introduced.

Hardware awareness is intentionally limited: exact Intel Core i3-10100
and MSI H410M-A PRO identification permits published capability annotations.
Memory speed comes from DMI and power limits from Linux RAPL; these are
reported values, not guarantees of firmware applicability or stability.
The 2667 spelling is treated as the nominal 2666 MT/s bin.

Reference backend contract: [LinuxBoot revision 2c844928](https://github.com/linuxboot/uefisettings/tree/2c8449282bc07207b507a07b946e9746243fa103),
[Question schema](https://github.com/linuxboot/uefisettings/blob/2c8449282bc07207b507a07b946e9746243fa103/thrift/uefisettings_backend.thrift),
[UEFI HII specification](https://uefi.org/specs/UEFI/2.10/33_Human_Interface_Infrastructure.html),
[Intel i3-10100 specifications](https://www.intel.com/content/www/us/en/products/sku/199283/intel-core-i310100-processor-6m-cache-up-to-4-30-ghz/specifications.html)
and [MSI H410M-A PRO specifications](https://www.msi.com/Motherboard/H410M-A-PRO/Specification).
The external backend is not bundled or installed automatically.

Condition annotations are separated from the displayed stored value; the
original answer is preserved for evidence and inspection. Callback-dependent
or unresolved questions show corroborated filtered options for inspection,
never for staging a change. Explicit live visibility simulation is available
with `sudo siliconhelm tui --simulate-access-level administrator` (or `user`).
This is an assumed AMI access level, not authentication. Both reads use the
same assumption; unsupported backends fail closed. Simulation disables
preview staging, firmware/runtime writes, AMI export and snapshot saving.
Normal discovery never assumes a firmware access level.
QEMU/OVMF integration and real upgraded-backend validation remain outstanding.

## BIOS-style Settings browser

Press **8** for the simplified catalogue. Choose a group with the arrow keys and Enter:

- CPU configuration: core count, turbo, C-states, Speed Shift, thermal protection.
- Memory configuration: XMP/EXPO, frequency, reference clock, gear, timing mode, voltage.
- Power and thermal limits: PL1, PL2, time window, current limits and CPU Lite Load.
- Cooling: CPU/system fan configuration (press **f** for the existing curve preview).
- Boot and security: boot mode, fast boot, Secure Boot.
- Storage and platform: storage mode, virtualization, IOMMU, power recovery, Wake on LAN.

Only curated labels found in the current catalogue appear. Select a setting and press **Enter** or **p** to stage a preview; press **i** to inspect details. Multiple records are grouped under one entry. Explicitly choose a variant unless the backend uniquely identifies a selectable candidate and every other variant is explicitly blocked. Mixed answers are reported as mixed, never resolved automatically. Numeric previews require supported native range and identity evidence. Reported values are not necessarily effective runtime values; tab 3 shows kernel-reported power limits.

Press Esc or select the back row to return to the categories. **a** switches between simplified settings and the complete raw catalogue, where **c** cycles filters. The existing **v**, **x**, **f**, **b** and **r** actions still work in the relevant tabs. All HII previews remain non-writable. Unrecognised vendor labels remain available in the raw catalogue; the simplified view is not a reconstruction of the physical BIOS's visibility rules.

Native IFR details in tab 9 now show literal condition assessments and withhold candidates for duplicate or zero question IDs within a package/form-set. Dynamic expressions, device-dependent conditions, and authoritative write identities remain unverified. See the [UEFI HII specification](https://uefi.org/specs/UEFI/2.10/33_Human_Interface_Infrastructure.html) for expression encoding.

## Optional system tools

`dmidecode`, `decode-dimms` (i2c-tools), `fwupdmgr`, and `uefisettings` provide additional information when installed and supported. Install and validate firmware utilities separately; SiliconHelm does not download, bundle or install vendor software. Only use trusted, compatible tools. Some commands require root.

Offline snapshots can be inspected without firmware writes:

```sh
siliconhelm tui --questions ./uefi-questions.json \
  --forms ./uefi-forms.txt --hiidb ./hiidb.bin
siliconhelm native ./hiidb.bin > native-metadata.json
```

The snapshots may not reflect the running system. Explicit offline snapshot mode disables TUI firmware and governor modification controls. Hardware monitoring still reads the local machine.

## Firmware safety and limitations

Generic HII and fan previews cannot be applied. The narrowly scoped experimental NumLock procedure in v0.4.24 below is a separate gated operation. Native metadata is experimental: question IDs, raw storage fields and conditional scopes are not proof of identity, writability or applicability. The internal parser evaluates only standalone literal TRUE/FALSE conditions experimentally; compatible external backends can supply additional evidence. Other expressions remain unknown, and neither a literal assessment nor the absence of a supported active condition proves applicability. Vendor-specific bitfields and hidden options may not be understood. No raw EFI writes, AMI import, fan hardware writes, BIOS flashing, automatic reboot or recovery automation are implemented. The supported fwupd enumeration-write path and runtime governor controls require explicit actions; firmware changes require tested physical or out-of-band recovery. Review all settings and platform compatibility before proceeding.

Diagnostic snapshots live under `/var/lib/siliconhelm/snapshot-*` with private permissions. They are **not restorable NVRAM backups** and must never be imported as such. Firmware exports may contain private machine data: do not publish them.

## Testing and release status

Run `python3 -m unittest discover -v`. Tests use synthetic fixtures and mock hardware operations. Real-board validation is separate from automated testing; no unit-test result establishes firmware write safety. The v0.4.4 numeric range and extended backend identity checks need testing against real HII binaries.

## Real HII binary acceptance test (read-only)

Use a privately retained HII binary, or extract one with a trusted compatible backend using `sudo uefisettings hii extract-db /path/to/private/hiidb.bin`. No privileged operation is needed if the binary already exists. Do not commit the binary or its output.

From the checkout:

```sh
umask 077
python3 siliconhelm_native.py /path/to/private/hiidb.bin > /path/to/private/native-metadata.json
```

Check for valid nonempty JSON and verify all records have `write_allowed: false`. Inspect representative questions in tab 9 with matching question and IFR exports from the same snapshot. Compare form-set information and numeric option encodings. Conflicting encodings must withhold candidates; matches remain candidate metadata. Successful parsing does not establish native identity, visibility, applicability or safe write capability.

## Licence and acknowledgements

SiliconHelm is free software licensed under the GNU General Public License, version 3 or (at your option) any later version (GPL-3.0-or-later). See [LICENSE](LICENSE). It is provided without warranty to the extent permitted by applicable law, including no implied warranty of merchantability or fitness for a particular purpose.

See [third-party notices](THIRD_PARTY_NOTICES.md), [security policy](SECURITY.md) and [contributing guidelines](CONTRIBUTING.md). This remains a draft development release.


## v0.4.5 — configuration assessment and virtual firmware lab

`sudo siliconhelm bios assess --name 'DRAM Frequency'` reports the observed
configuration path, native identifiers, stored answer, flags and blockers
without attempting a write. Omit the filter for a private full catalogue;
firmware metadata can be sensitive. The same assessment is shown in curated
setting inspection. Results are diagnostic, never authorization. Even a
runtime EFI storage candidate has not been verified writable. AMI buffer
stores and callbacks require separate vendor/protocol evidence; an assumed
access level is not firmware authentication.

The pinned upstream LinuxBoot revision
`2c8449282bc07207b507a07b946e9746243fa103` includes QEMU/OVMF HII tests.
The **Virtual firmware lab** workflow extends its HII scenario with a
numeric restoration and further reboot check. Writes are made only by the
upstream guest CLI on disposable virtual NVRAM; no host firmware access or
SiliconHelm HII apply command is introduced. The lab is not proof of
compatibility with AMI firmware. See [configuration design](docs/configuration.md).


`sudo siliconhelm bios preflight --form-set-guid UUID --question-id ID --expect OLD --value NEW`
performs a fresh read-only comparison against a unique identity, checks the
value against corroborated choices/range, and reports outstanding recovery
requirements. It always returns `write_allowed: false`; no apply token is
created even if the value checks pass.

## v0.4.6 — native UEFI protocol discovery

The separate `SiliconHelm.efi` application inventories HII package lists and
configuration-access method availability before ExitBootServices. A separate
lab-only executable tests EDK2 DriverSample configuration routing, a known
callback, and restoration across disposable OVMF boots. Only the read-only
application is exported from CI. See [native bridge design](docs/uefi-bridge.md).

## v0.4.7 — headless Linux capability discovery

Prefer Linux over SSH; the physical EFI probe is for firmware capabilities that
cannot be established through Linux. The following new command does not need
root, a monitor, USB or a reboot:

```sh
siliconhelm bios runtime
```

It reports the EFI variable **namespace** status, selected setup-like variable
names, HII ACPI table presence, firmware attributes, WMI presence, CPU policy
state and live package power constraints (microwatts and microseconds). Missing
or unreadable controls remain unknown. A name or a reported power constraint
does not establish configurability or safety. No raw EFI variable values are
read by the native Linux probe.

If the independently installed trusted HII backend is available, request a
filtered view of its current observed answers and option evidence:

```sh
sudo siliconhelm bios runtime --name 'Power Limit'
sudo siliconhelm bios runtime --name 'DRAM Frequency'
```

The filtered report uses the existing read-only backend and unique native IFR
correlation; backend reads are not atomic and can access firmware metadata.
It compares a uniquely correlated native candidate store's *exact name and GUID* with the Linux
namespace without decoding bytes or guessing offsets. Matching names do not
prove a read/write path; buffer, callback, ambiguous and unresolved candidates
remain unverified. If the backend fails, the other Linux observations are
returned with HII state unavailable and exit code 2. No new setting writes or
automatic reboots have been introduced. Keep reports private.

The mandatory [headless recovery design](docs/headless-recovery.md) tracks
snapshots, drift detection, suspected CMOS reset, boot verification and safe
selective restore. These are **release gates for new persistent HII/EFI writes**,
not implemented recovery automation.


## v0.4.8 — private snapshots and advisory drift

Use the root-controlled, private snapshot directory at
`/var/lib/siliconhelm/recovery` (0700; files 0600), with explicitly scoped
setting names. Capture writes only a local JSON observation, never firmware:

```sh
sudo siliconhelm bios snapshot capture before --name 'Power Limit' --name 'DRAM Frequency'
sudo siliconhelm bios snapshot capture after --name 'Power Limit' --name 'DRAM Frequency'
sudo siliconhelm bios snapshot diff before after
sudo siliconhelm bios snapshot status
```

If the machine is healthy, explicitly nominate an observed snapshot as a
baseline; comparable stored answers must still agree with a fresh observation:

```sh
sudo siliconhelm bios snapshot baseline before --confirm-healthy
sudo siliconhelm bios snapshot drift
```

This is operator-confirmed, **not** automatic boot/service/stability validation.
No service or automatic restoration is installed. Snapshots preserve only
uniquely correlated, normally selectable numeric or enum/checkbox answers
with corroborated values; blocked, missing, ambiguous and unsupported settings
are not inferred to have changed. Free-text/unclassified settings and suspected
secret labels are excluded. The scope can be partial even on a healthy system.
Hardware and firmware fingerprints and per-question schema hashes prevent
comparison after known identity changes; they do not prove field identity for
writes. Missing or placeholder DIMM locator, capacity, type or manufacturer
blocks baseline designation and drift comparison. Starting in v0.4.8.1, a
missing DIMM part number can instead use a unique, non-placeholder 8-digit
hex SMBIOS serial with known rank; only a machine-scoped pseudonymous digest
is retained, never the raw serial. This is an advisory firmware-reported
identity, not proof of authenticity. Recapture snapshots after changing the hardware identity scheme. Live RAPL
settings are intentionally not mixed into stored-answer snapshots. A broad change of at least five comparable entries and half of a
complete selected scope raises a possible reset advisory, not proof of a reset.
No restore tokens or raw EFI-variable blobs are saved. Treat snapshots and
their output as private; do not commit them. Retain off-host backups securely.

The virtual lab caches pinned Rust build inputs, immutable DriverSample and
checksum-verified guest packages, keyed by the build environment and source
inputs. No mutable VM NVRAM or test result is cached. Both EFI apps use one
EDK2 checkout/BaseTools build; every ready-for-review PR still runs all virtual boot and
restoration tests. Cold/warm hosted timings must be measured before claiming
a speed improvement.


## v0.4.9 — opt-in boot-time BIOS observation

After capturing and explicitly confirming a healthy baseline on the current
hardware, run a read-only comparison without rebooting:

```sh
sudo python3 siliconhelm.py bios snapshot boot-check
sudo python3 siliconhelm.py bios snapshot boot-status
```

Install the reviewed source and optionally enable the systemd timer:

```sh
sudo sh install.sh
sudo systemctl daemon-reload
sudo systemctl start siliconhelm-boot-check.service
sudo siliconhelm bios snapshot boot-status
sudo systemctl enable --now siliconhelm-boot-check.timer
sudo journalctl -u siliconhelm-boot-check.service -n 20 --no-pager
```

Installation does **not** enable or start the checker. The timer runs once
approximately two minutes after each Linux boot, rather than holding up boot.
Enabling the timer on an already-running host may trigger it immediately. The
service needs an existing private recovery directory (created by snapshot CLI),
the trusted HII read backend and an operator-confirmed baseline. Stop future
checks with `sudo systemctl disable --now siliconhelm-boot-check.timer`.

The latest private report records boot identity, baseline identity, comparison
and advisory status; journal entries contain only counts/status, never setting
values. A stale report, interrupted check, absent/invalid baseline, unreadable
firmware, hardware mismatch, reduced coverage or actual drift must not be
treated as confirmation of health. A partial baseline can match all previously
comparable entries while other settings remain unknown. Broad observed drift
warns when at least five and at least half of baseline-comparable settings
actually differ; partial coverage never asserts a CMOS reset. No automatic
baseline promotion, firmware changes, restore, reboot, service health or POST
guarantee is provided. The timer is a boot observation, not a recovery service.


## v0.4.10 — separate live runtime baseline and installer portability

The installer copies a tracked regular launcher instead of reading /dev/stdin.
The Linux CI includes real install/reinstall smoke tests on disposable Ubuntu
24.04 and 26.04 runners, recording the coreutils implementation. No services
are enabled or started by installation.

On a healthy system, inspect current live observations and optionally establish
a separate baseline:

```sh
sudo siliconhelm bios snapshot runtime-observe
sudo siliconhelm bios snapshot runtime-baseline --confirm-healthy
sudo siliconhelm bios snapshot runtime-drift
sudo systemctl start siliconhelm-boot-check.service
sudo siliconhelm bios snapshot boot-status
```

Explicitly add `--replace` only when confirming a new runtime baseline.
Two identical observations and complete hardware identity are required. The
private runtime baseline is separate from the existing persistent BIOS baseline;
upgrading alone does not create or replace either one. The boot checker reports
runtime state separately and raises journal warning priority for runtime drift,
reduced coverage or unavailable evidence. Without an opted-in runtime baseline,
the existing BIOS check continues normally.

Observations include Linux RAPL package long/short/peak constraints, enable
flags and time windows (µW and µs), Intel pstate no-turbo and generic boost flags,
CPU policy min/max limits in kHz (bound to driver and CPU membership), and
SMBIOS-reported configured DRAM transfer rates in MT/s per populated slot.
Missing or unsupported fields remain unknown; no live frequency, power
consumption or measured memory clock is inferred. A configured transfer rate
reported by SMBIOS is not an independent real-time measurement. Runtime limits
can legitimately change under OS power policies and kernel drivers. Runtime
drift is not evidence of a CMOS reset or proof of persistent BIOS changes.
No settings are applied or restored, no health verification is claimed, and
hardware or firmware changes require fresh baseline confirmation.

## v0.4.11 — opt-in post-boot Linux health policy

Choose essential **systemd service units** and advisory limits appropriate to
your own machine. The following example is not a universal hardware safety
profile; inspect your system and choose the thresholds yourself.

```sh
sudo siliconhelm bios snapshot health-configure \
  --service ssh.service --service docker.service \
  --max-cpu-temp-c 85 --min-root-free-percent 10 \
  --min-memory-available-percent 10 --min-uptime-seconds 120
sudo siliconhelm bios snapshot health-policy
sudo siliconhelm bios snapshot health-check
sudo systemctl start siliconhelm-boot-check.service
sudo siliconhelm bios snapshot boot-status
```

No policy is created or changed by installation. Replace a saved policy only
with explicit `--replace` and the complete set of desired services/thresholds.
The existing boot timer uses the saved policy on its next run; there is no
automatic restart, remediation, baseline promotion or additional timer.

The health report observes systemd's manager state, load/active state of the
selected services, Linux uptime, available root filesystem blocks, available
RAM and the maximum observed Intel coretemp package temperature. Missing
or unsupported sensors and unavailable service state are unknown, not passed.
An active unit may be a successful exited oneshot; active does not prove
application availability, container health, or network reachability. The
temperature check does not cover VRMs or guarantee cooling safety. Other CPU
sensor types are not guessed. Thresholds are advisory and do not alter hardware.

`policy_passed` means every configured check returned a passing observation
at that instant. It does **not** establish validated sustained stability,
application health, safe firmware write eligibility or a successful future
boot; `health_verified` remains false. Health evidence and baseline drift are
reported separately. Failures, unknown evidence and invalid policy raise the
journal severity, and only counts/status are written to the journal.
The detailed private report can be read with `boot-status`, which also
indicates whether the report matches the current boot and health policy.

There is no support for automatic rollback or persistent BIOS writes yet.

## v0.4.12 — native numeric observation and coverage diagnostics

From Linux over SSH, inspect exactly why scoped BIOS questions are or are not
comparable, without creating a snapshot or replacing any baseline:

```sh
sudo siliconhelm bios snapshot coverage --name 'Power Limit' --name 'DRAM Frequency'
```

The report counts each matching row once (even when filters overlap), reports
missing/ambiguous identity, unavailable normal-mode observations, conflicting
backend reads, callback/restriction evidence and unsupported values separately.
It includes native kind, storage type and visibility where known. Sensitive
names are omitted and counted; no stored answers, raw variables or hardware
fingerprints are printed by this command. Firmware question labels can
themselves contain values; keep detailed reports private.

The native parser additionally recognises standard signed decimal and
unsigned hexadecimal numeric bounds (UEFI 2.10A, EFI_IFR_NUMERIC). Snapshot
observations can compare those values only with unique native identity,
matching normal/inclusive backend answers, supported buffer storage, supported
matching flags and an in-range, step-aligned number. Hexadecimal requires an
explicit 0x prefix; new numeric observations are normalized to decimal for
comparison. Unknown vendor GUID opcodes anywhere in the form-set withhold the
new encoding evidence conservatively. No raw variable data or guessed offsets
are read by SiliconHelm. Numeric previews and configuration preflight still
use the old unsigned-decimal-only rules.

Existing unsigned-decimal and enum schema hashes and saved baselines are
preserved. Newly supported native numeric encodings have distinct schema
evidence; previously unknown fields cannot be retroactively established as
unchanged. Capture a new labelled snapshot if coverage improves, inspect the
diff, and explicitly confirm a new healthy baseline only when appropriate.
No automatic promotion, restore, write support or reboot is introduced.

A coverage report diagnoses the actual installed backend and firmware. Some
boards, including vendor-specific AMI forms, may gain no new comparables;
no reduction in unknown settings is guaranteed without physical validation.

## v0.4.13 — hidden settings and dependencies

Hidden does not mean unsupported. Inspect any matching questions (visible,
suppressed, disabled, grayed-out or unresolved), without changing the baseline:

```sh
sudo siliconhelm bios snapshot hidden --name 'Power Limit' --name 'DRAM Frequency'
```

The native IFR parser exposes symbolic postfix instructions for a subset of
standard UEFI enclosing suppression, disable and gray-out expressions:
question-ID/value equality, question-ID equality, value-list membership,
direct question references, integer/Boolean literals and Boolean/comparison
operators. Scoped expressions have bounded parsing and arity checks.
Unsupported instructions, nested expression semantics, malformed expressions
and unresolved references remain partial. Dependency targets are correlated
by unique form-set/question identity and matching native package, even if
their names do not match the filter. No dynamic expression evaluation,
recursive rule resolution, cross-form-set reference resolution or hardware
applicability proof is provided. Legacy visibility and baseline semantics
are unchanged.

To explicitly inspect repeatable backend-reported answers and advertised
enum choices, run a second read:

```sh
sudo siliconhelm bios snapshot hidden --name 'Power Limit' --name 'DRAM Frequency' --values
```

Values are withheld when identities, backend state, flags, native metadata,
answers or observations disagree, or when annotation, range or option
evidence is insufficient. Numeric answers currently support the established
unsigned decimal range/step rules only. Advertised choices may themselves
be hidden or inapplicable; they are not validated configuration options.
Firmware labels may include values. Keep detailed output private; sensitive
question names and answers are omitted, and dependent values are not exported.

These are separately labeled inspection observations, not independent
verification of stored bytes. No raw EFI variable decoding, vendor callbacks,
setting changes, baseline changes, reboot or restoration are introduced.

## v0.4.14 — dependency investigation and access-level simulation

Inspect the named settings and recursively discover their uniquely correlated
same-package dependency questions, including unnamed questions:

```sh
sudo siliconhelm bios snapshot dependencies --name 'Power Limit' --name 'DRAM Frequency' --values
```

The dependency report includes native storage metadata, bounded dependency
expansion (up to 256 additional IDs, with explicit truncation), and symbolic
condition results. It uses repeatable backend-reported unsigned numeric values
and, for OneOf questions, exact matching labels linked to numeric option
encodings by matching native and text IFR signatures. It never assumes enum
values from option ordering in JSON. Ambiguous identities, missing values,
unsupported types, callbacks, changed observations, partial expressions and
conflicting option mappings remain unknown. Boolean and unsigned integer
expressions are evaluated conservatively; no short-circuit inference from
missing inputs. This is inspection only, not proof of actual setup-browser
visibility or hardware applicability.

On Nimbus (MSI H410M-A PRO, BIOS 1.91), prior runtime diagnostics reported
that question 4136 (0x1028) refers to AMI's SystemAccess browser context.
The backend explicitly reported that the SystemAccess EFI variable was
unavailable and described the mapping administrator=0, user=1. v0.4.13
independently decoded GrayOutIf(4136 == 1) on the MSI long/short duration
power controls and a DRAM frequency variant. v0.4.14 recognizes this exact
diagnostic when present and reports whether the dependency's native store
name/GUID also matches. It does not infer meaning from ID 4136 alone or
assume the current access level from Linux root privileges.

Explicit hypothetical browser-access simulations use the existing trusted
backend's access-level option (if supported):

```sh
sudo siliconhelm bios snapshot dependencies --name 'Power Limit' --name 'DRAM Frequency' --values --simulate-access-level administrator
sudo siliconhelm bios snapshot dependencies --name 'Power Limit' --name 'DRAM Frequency' --values --simulate-access-level user
```

Simulations are marked in the report and never establish authentication,
live access level, actual storage values, configuration eligibility or
baseline evidence. No firmware variable writes, reboots, authentication
changes, firmware callback execution or recovery actions are introduced.
Detailed reports can contain private configuration information.

## v0.4.15–0.4.17 — Linux access-path investigation and trial verification

These three milestones are delivered together as version **0.4.17**. The
physical write release gate [#7](https://github.com/sultanhq/SiliconHelm/issues/7)
remains open. No new live administrator authentication, persistent write,
automatic reboot or restore mechanism is included.

### v0.4.15: investigate access routes from Linux

```sh
sudo siliconhelm bios snapshot access-paths --name "Power Limit" --name "DRAM Frequency"
```

This repeats normal (non-simulated) HII reads, expands dependencies, and
correlates a uniquely identified repeated native store against the exact
EFI variable name and GUID in Linux. For matching scoped buffer/EFI-buffer
stores only, a read-only file descriptor reads the four-byte efivarfs
attribute header ([Linux efivarfs documentation](https://docs.kernel.org/filesystems/efivarfs.html)).
The report separates namespace presence, readable attributes, nonvolatile
and runtime flags, declared/observed size, and raw IFR location/width hints.
It does not read or export variable payload bytes, interpret an unverified
offset, open a variable for writing or alter file attributes. Backend
observations may separately read firmware as in earlier versions.

A matching HII buffer name does not establish the ConfigAccess routing
contract. A filesystem write bit does not prove firmware write permission.
Nonvolatile attributes do not prove that a particular setting survives
reboot. Vendor GUID extensions withhold standard width hints. Explicit
AMI SystemAccess diagnostic mappings can be evaluated hypothetically for
single-reference expressions, separately from live observations; no assumed
role is treated as an authenticated administrator.

### v0.4.16–0.4.17: controlled experiment evidence

The disposable OVMF lab is the only new write test executing changes,
and it uses virtual firmware only. It now requires
immediate readback, rejects a stale expected value in the same guest boot,
checks the changed value on a separate boot, restores the fixture and
checks the original on another boot. The pinned upstream Linux guest tests
also exercise write/readback/persistence/restoration. Neither lab proves
MSI/AMI administrator access or write compatibility.

A separate, opt-in **external trial observer** records the before/after
evidence on Linux for an independently approved operator-managed change.
It is **not** an apply token or a recommendation to modify any setting.
Use only a previously verified safe, reversible ordinary BIOS setting
with tested physical/out-of-band recovery and a passing configured Linux
health policy. Do not use hidden/restricted, memory training, voltage,
boot/security or unknown power settings for physical experimentation.
Normal-mode comparable numeric/enum observations and an explicit original
and proposed value are required; no simulated access or hidden setting is
made eligible.

Commands (replace placeholders only after agreeing a suitable test):

```sh
sudo siliconhelm bios snapshot trial-begin TEST_LABEL --name "VERIFIED_SETTING_SCOPE" --form-set-guid FORM_SET_UUID --question-id QUESTION_ID --expect ORIGINAL --value PROPOSED --recovery-access --confirm-external-test
sudo siliconhelm bios snapshot trial-observe TEST_LABEL
sudo siliconhelm bios snapshot trial-status TEST_LABEL
sudo siliconhelm bios snapshot trial-quarantine TEST_LABEL
```

The begin command only saves a private record. After an independently
approved external change, observe its reported value; observe again after
a distinct Linux boot. After independently restoring the original, observe
it and observe again after another distinct boot. Do not use the observer
to decide whether an unverified write is safe. No trial command performs
a BIOS edit or restarts the computer. A same-boot persistence check
waits rather than claiming success. A mismatch, incompatible hardware or
schema, changed comparable scope, missing evidence or failed health policy
quarantines the trial. A quarantined/completed trial is immutable to these
commands and never automatically replayed. Only one pending trial is
allowed. Keep the private records backed up off-host; raw firmware data
is not a restorable backup.

Every successful observation records separate scoped firmware and runtime
evidence plus point-in-time Linux health checks and the Linux boot ID.
Runtime differences are advisory; observation of the same backend answer
on multiple boots is not proof of an independently verified stored byte,
effective behaviour, stability, administrator access, or Linux write
capability. The boot service reports pending/quarantined trial counts but
never advances or restores a trial automatically. No baseline promotion.
If Linux never boots, software cannot recover the platform.

Nimbus initial acceptance: run the new access-path report over SSH, then
the existing boot-check service and inspect its journal. This requires
no reset, change, or reboot. A physical external trial is a later optional
step, after evidence and recovery review.


## v0.4.18–0.4.20 — field corroboration and write-route evidence

Delivered together as **0.4.20**, with no new physical firmware write
primitive. The previous external trial interface remains available.

### v0.4.18: corroborate declared field candidates

```sh
sudo siliconhelm bios snapshot fields --name "Power Limit" --name "DRAM Frequency"
sudo siliconhelm bios snapshot fields --name "Power Limit" --name "DRAM Frequency" --compare-administrator
```

This investigation retains the GUID opcode shapes (including unknown
vendor GUIDs) and raw standard-header hints. It does not assume a
vendor extension has standard byte semantics. It rejects malformed or
incomplete GUID coverage, recognized EDK II bit-store markers, unsupported
scalar headers, inconsistent identities and out-of-bounds fields.
Only exact scoped buffer variables with a repeated native identity and
matching declared EFI payload size are read. Bounded read-only efivarfs
reads compare the entire variable twice in memory, then compare the one
declared candidate offset/width with a repeatable encoded backend reference.
There is no search for a convenient matching offset and no raw payload,
payload hash or mismatching raw value in the report. Depending on the
backend's own implementation, the two read routes may interpret the same
bytes, and agreement (especially zero or overlapping aliases) is not
proof of correct vendor field semantics. The report counts distinct
agreeing locations, nonzero agreements and other known candidate range
overlaps. Unrecognized extensions and unsupported fields remain unresolved.

Dependencies with no reference may contribute to explicitly hypothetical
condition results, not actual visibility or authentication. Optional
administrator comparison uses backend simulation only; even an agreeing
administrator-only value cannot establish real administrator access.
Reports contain private configuration observations; review before sharing.

### v0.4.19: identify available write-route evidence

For each readable candidate store, report nonvolatile/runtime attributes,
observable filesystem read-only and immutable flags, authenticated-write
attributes and mode bits. Inspect the existing fwupd catalogue for
advertised writable enumerations without inferring a HII identity mapping.
Absence of a reported barrier does not prove permission or safe routing.
No write-open, flag removal, authentication change, ConfigAccess callback,
new write command or capability claim is introduced. Linux administrator
authentication and administrator-restricted setting writes remain unverified.

### v0.4.20: corroborate change and restoration across boots

The disposable OVMF fixture now requires independent GetVariable readback
of its known sample structure in addition to HII ConfigRouting results,
including after separate reboot and restoration. This exercises a known
virtual layout, not MSI hardware or Linux administrator authentication.

For an independently approved external trial, add
`--require-field-evidence` to the existing `trial-begin` command.
This additionally requires a matching normal-mode, nonvolatile scalar
candidate without known overlapping candidate ranges and with a distinct
corroborated alternate encoding. Each subsequent observation must retain
the same layout hypothesis, attribute mask and correct encoded value, as
well as meeting the existing hardware, scope, health and separate-boot
checks. Changed or missing evidence quarantines the trial. A successful
trial reports field change and restoration observed across boots; it still
does not prove a Linux write mechanism, vendor-layout identity, effective
behaviour or stability. The observer never performs or authorizes the
change, reboot or restoration.

Initial Nimbus acceptance is strictly read-only: run the fields reports
above and the existing boot-check service. Do not start an external trial
until a specific safe ordinary setting, an independent edit route and
physical recovery are agreed. Issue [#7](https://github.com/sultanhq/SiliconHelm/issues/7)
remains the physical write release gate.


## v0.4.21–0.4.23 — Linux write-readiness and guarded fixture transaction

Combined development release **0.4.23**. The physical write gate
[#7](https://github.com/sultanhq/SiliconHelm/issues/7) remains open.

### .21: decode the actual Tiano extension subtype and observe the provider

The native IFR parser distinguishes the documented Tiano label, banner,
timeout, class and subclass opcodes by exact GUID, subtype, packed length
and scope. The known label number is retained; unknown extension payloads
are not exported. Equal lengths alone cannot distinguish the subtypes.
The reference is EDK II's
[MdeModuleHii.h at the pinned revision](https://github.com/tianocore/edk2/blob/2970e5699ba6267f3384ffab20f96647578aebc8/MdeModulePkg/Include/Guid/MdeModuleHii.h).
Even if every observed GUID opcode is a recognized label, the report does
not establish vendor layout, auth, or callback semantics. Existing
conservative evidence gates stay in place. The new shape metadata can
change field witness digests; complete or quarantine any pending field
trial before upgrading. Existing snapshot baselines are not rewritten.

```sh
sudo siliconhelm bios snapshot fields --name "Power Limit" --name "DRAM Frequency" --compare-administrator
sudo siliconhelm bios snapshot write-readiness
```

The latter command defaults to logo and NumLock names; repeat `--name`
for another scope. It hashes the trusted installed LinuxBoot executable
and checks only its version and fixed `hii get --help` / `hii set --help`
commands, reporting whether exact identity selection, JSON, access-level
simulation and related switches are advertised. No actual set is attempted.
The [upstream documentation](https://github.com/linuxboot/uefisettings#ami-setup-access-level)
explains the difference between AMI setup visibility simulation and
firmware authentication. Root access, an advertised writer and lack of
authenticated-write attribute are not authorization. The kernel's
[efivarfs documentation](https://docs.kernel.org/filesystems/efivarfs.html)
describes the protective immutable flag. Do not remove it on a physical
machine as a discovery step.

### .22: guarded, disposable Linux write transaction

After the existing upstream HII write/persistence/restoration scenarios,
the pinned virtual DriverSample fixture undergoes a separate Linux
transaction. The lab-only Rust test checks a repeatable backend answer and
the exact known variable/attribute/byte; records and syncs a private
synthetic backup, rechecks before writing, invokes the upstream writer
in ordinary mode, and demands exact whole-variable readback. A stale
expected value is refused without invoking a set. On a distinct guest
boot it requires the changed value, restores only that field, then checks
the complete original bytes on another boot. The host verifier consumes
all three logs, checks distinct boot IDs, exact backup evidence and
byte-for-byte full-store persistence/restoration. The bytes in these logs
are only the pinned **synthetic** fixture, not hardware data; the guest
backup file itself is ephemeral, while the CI logs retain the synthetic
evidence. No raw store is replayed. The fixture test is not installed by
`install.sh` and uses no host EFI variable or host disk.

The virtual test must actually pass in CI for the reviewed commit. A local
Python test or a skipped draft workflow does not establish VM success.
Neither the lab nor any CLI preview verifies physical Linux writes.

### .23: prepare Nimbus acceptance without changing firmware

`write-readiness` reports exact ordinary logo/NumLock enum candidates
with normal-mode repeatable values, distinct encoded alternatives,
nonvolatile store evidence and known overlap checks. Such a name is only
a candidate for review: no setting is declared safe or writable merely
because its label matches. Hidden/admin-only, voltage, memory, power,
boot-order and security settings are not first-trial targets. All results
have `write_allowed: false`, including those without a visible file-level
barrier. A candidate may be absent on a given board.

After reviewing the actual report, select one independently approved
ordinary setting with a tested physical/out-of-band recovery path. Use
the read-only preview (substitute exact identity and values from evidence):

```sh
sudo siliconhelm bios snapshot write-preview --name "EXACT_SETTING_NAME" --form-set-guid FORM_SET_UUID --question-id QUESTION_ID --expect ORIGINAL --value PROPOSED
```

The preview repeats the same scoped observation, encoded field witness and
configured health checks as the external observer, requires an ordinary
display/keyboard enum and exact original value, and creates no trial.
It is not an apply token.

Only after the lab, physical recovery, candidate review, and explicit
operator approval, prepare the existing external observer:

```sh
sudo siliconhelm bios snapshot trial-begin TRIAL_LABEL --name "EXACT_SETTING_NAME" --form-set-guid FORM_SET_UUID --question-id QUESTION_ID --expect ORIGINAL --value PROPOSED --require-field-evidence --recovery-access --confirm-external-test
```

A separately approved external edit route must be validated for that
specific setting first. Do not use the raw EFI field hypotheses, remove
immutable flags, pass unsafe writer options, or use administrator simulation
to perform a physical edit. Make the independently approved change;
`trial-observe TRIAL_LABEL` once after the change and once after a distinct
Linux boot; restore through that approved route and repeat the two
observations. Review `trial-status TRIAL_LABEL` each time. Stop and quarantine
on any mismatch, scope change, missing readback or failed health check.
Do not reseed the baseline to make a failure pass. Software cannot run
before Linux boots; if POST fails, the tested recovery route is required.
A successful external observation is not, on its own, proof that Linux
performed the write. Physical Linux write/administrator authority remains
an explicit outstanding acceptance gate, not a feature enabled by this
release.


## v0.4.24 — first physical Linux write experiment (MSI Nimbus only)

Issue [#7](https://github.com/sultanhq/SiliconHelm/issues/7) remains open.
This is not general BIOS write support. The only candidate is the ordinary
Bootup NumLock State question 3201 in the measured H410M-A PRO (MS-7C89)
BIOS 1.91. The restricted alias 3324 is corroborated, never written or
used as authority. The experimental scanner requires repeated complete
option encodings (On=1, Off=0), a matching existing Setup variable of the
measured size, the two expected offset-zero references, benign measured
Tiano classifications and a simple literal enum without write expressions.
Unknown or extra ranges, flags, callbacks, conditions and layouts fail
closed. Generic preflight and overlap guards are unchanged.

The source-reviewed LinuxBoot 0.1.6 implementation
([exact selector](https://github.com/linuxboot/uefisettings/blob/2c8449282bc07207b507a07b946e9746243fa103/src/main.rs#L366-L377),
[existing-variable patch](https://github.com/linuxboot/uefisettings/blob/2c8449282bc07207b507a07b946e9746243fa103/src/lib/hii/efivarfs.rs#L220-L280),
[immutability guard](https://github.com/linuxboot/uefisettings/blob/2c8449282bc07207b507a07b946e9746243fa103/src/lib/chattr.rs#L126-L172))
temporarily clears Linux's immutable flag for unknown EFI variables and
attempts to restore it on drop. That restoration is best effort upstream,
so the experiment demands the original immutable flag before and after
each actual write. It uses the exact measured executable hash and version;
the hash is not proof of the build's provenance. Verify the installed
backend was built from the reviewed source before confirming it. No raw
write/open, manual immutable removal, unsafe flag, simulated administrator,
volatile write, arbitrary setting/offset, or new variable is exposed by
SiliconHelm. The backend write is not an atomic compare-and-swap; do not
run other firmware tools concurrently.

**Only after maintainer review, actual green virtual lab/CI and with a
maintenance window, confirmed physical BIOS recovery and known-good
baselines**, run the following commands individually. Preparation is
read-only. Back up important data and record boot/storage settings locally
before proceeding; a CMOS reset is not guaranteed to recover every fault.
The BIOS baseline's filters and entries must exclude both NumLock
questions (the existing Power Limit / DRAM Frequency scope is suitable).
Preparation rejects an incompatible baseline before asking for a BIOS
change. The configuration operations for BIOS/runtime baseline and health
policy share the trial directory lock; current validated evidence digests
are checked again before invoking a write. Do not manually edit the
private evidence files or replace baselines/policies during the trial.

1. Record the original On value, hardware, baselines, schemas and the
   private masked full-store fingerprint (no raw store backup/export).

   ```sh
   sudo siliconhelm bios snapshot numlock-prepare --confirm-recovery --confirm-backend
   ```

2. Use the physical firmware UI to change **only** Bootup NumLock State
   from On to Off, save, and boot Linux. Wait for the configured health
   policy's minimum uptime (120 seconds on Nimbus). Independently
   corroborate the changed ordinary answer and candidate byte on a
   distinct boot; the rest of Setup must match, including attributes.

   ```sh
   sudo siliconhelm bios snapshot numlock-calibrate --confirm-bios-change
   ```

3. If and only if the result is `calibrated`, explicitly restore the
   original On via Linux. The private journal is persisted before
   invoking the backend. An immediate complete Setup comparison permits
   only the one intended byte change, requires ordinary answer readback
   and immutable flag restored, and verifies existing health/baseline
   scope. No automatic reboot.

   ```sh
   sudo siliconhelm bios snapshot numlock-write --expect Off --value On --confirm-write
   ```

4. Only if `calibration restoration written` is reported, manually reboot,
   wait for minimum uptime, then verify persistence:

   ```sh
   sudo siliconhelm bios snapshot numlock-observe
   ```

   `calibration restored` is the first Linux write and persistent
   restoration milestone. The first change was performed manually in
   the BIOS; this does not yet establish a complete Linux-only cycle.

5. Optional separate Linux-only cycle, after reviewing the preceding
   result. Run the following separately; only reboot after successful
   immediate readback and observe after each distinct boot and minimum
   uptime:

   ```sh
   sudo siliconhelm bios snapshot numlock-write --expect On --value Off --confirm-write
   # Manually reboot only after "alternate written", then wait for health policy.
   sudo siliconhelm bios snapshot numlock-observe
   # Only after "alternate persisted":
   sudo siliconhelm bios snapshot numlock-write --expect Off --value On --confirm-write
   # Manually reboot only after "original written", then wait for health policy.
   sudo siliconhelm bios snapshot numlock-observe
   ```

   `complete` records both Linux-originated changes and original-value
   persistence. It is not proof that other settings, actual keyboard
   behavior, administrator access or arbitrary restore are supported.

```sh
sudo siliconhelm bios snapshot numlock-status
```

No phase runs automatically. A stale, interrupted, refused or mismatched
write is not retried automatically; an interrupted or quarantined private
journal cannot be replayed or replaced by this interface. Inspect the
firmware locally, manually restore On if necessary, and retain the journal
for review. The boot service only reports its advisory state. Other-byte
changes across boots (including legitimate firmware changes), absent
alias metadata, unknown flags or baseline drift deliberately stop this
experiment. No general recovery guarantee, automatic baseline promotion
or automatic restore is provided. Automated tests mock the physical
writer; the existing OVMF lab verifies the separate disposable transaction,
not this MSI-specific hardware path.

## v0.4.25 — Nimbus NumLock firmware profiles

The experimental procedure above now selects the ordinary question, restricted
alias, SystemAccess dependency and Setup payload size together.

| MSI H410M-A PRO BIOS | Ordinary | Alias | Dependency | Setup bytes |
| --- | ---: | ---: | ---: | ---: |
| 1.91 | 3201 | 3324 | 4136 | 3245 |
| 1.E0 | 3199 | 3328 | 4156 | 3237 |

The 1.E0 profile requires both measured field schema digests. In v0.4.25 its build date
was unavailable in the original report, so the complete machine baseline
and trial fingerprints bind the reported date. The original 1.91 date check
remains exact. Journals without a version belong to 1.91 only. No profile
override, migration or automatic baseline replacement is provided.

After an upgrade, check the existing evidence first. These commands do not
write firmware or start a trial.

~~~sh
sudo siliconhelm bios snapshot numlock-status
sudo siliconhelm bios snapshot drift
sudo siliconhelm bios snapshot runtime-drift
sudo siliconhelm bios snapshot health-check
sudo siliconhelm bios snapshot numlock-check
~~~

If hardware or firmware changed, review the new settings and health before
independently recapturing and confirming both baselines as described above.
Exclude NumLock from the BIOS scope. Preserve any existing trial journal
for review. Stop if a profile, baseline, backend or scan check fails.
A successful check verifies observations only. Independent physical On to
Off calibration, explicit recovery confirmation and all review and lab
requirements still apply. Physical 1.E0 writes and persistence remain
unverified. This adds no DRAM or power setting writes.

## v0.4.26 — Boot checks and NumLock observation recovery

The Nimbus MSI 1.E0 profile now requires the measured 04/22/2026 DMI date.
The timer and manual trial share a directory lock. A boot check retries
contention for up to 30 seconds, then emits a warning and skips the run
without replacing the previous report or marking the system degraded.
A skipped check provides no new health evidence. Run the service again
after the trial command finishes. Other lock and I/O failures still fail.

After a write, numlock-observe can now report health_pending (exit 2).
Resolve the indicated health checks and repeat only the observation on
the same boot. The journal remains pending only if the value, boot,
configuration, runtime and firmware evidence match. A failed immediate
write verification or a post-boot mismatch still quarantines the trial.
New quarantines retain a reason. External error text is withheld.

### Reviewing a v0.4.25 first restoration quarantine

Run this read-only command first. Compare current_value with expected_value
separately from compatible, which checks the surrounding evidence.

~~~sh
sudo siliconhelm bios snapshot numlock-diagnose
~~~

The old journal did not record why it quarantined. Only proceed after
independently checking the service log for the transient failure and
confirming no intervening firmware edits, retries or hardware changes.
Require an On readback, a distinct boot, compatible evidence and no
diagnostic error. If the cause is uncertain, leave the trial quarantined.

~~~sh
sudo siliconhelm bios snapshot numlock-recover --confirm-legacy-observation
sudo siliconhelm bios snapshot numlock-status
~~~

Recovery repeats the checks under lock and atomically saves the original
journal inside the updated record. It records a fresh observation of the
first restoration on 1.E0 only. It cannot reconstruct the failed check.
It never calls the firmware writer, retries a write, changes a baseline
or reboots. Interrupted writes, later phases and new quarantines are
ineligible. On refusal preserve the journal and investigate locally.
The optional Linux-only cycle remains a separate explicit experiment.
