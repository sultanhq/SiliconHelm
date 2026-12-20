# Security policy

## Supported versions

SiliconHelm is a development preview. Security fixes target the active development branch and latest published release when one exists. No support duration or response-time guarantee is made.

## Reporting vulnerabilities

Use the [private vulnerability reporting page](https://github.com/sultanhq/SiliconHelm/security/advisories/new) if enabled. Otherwise contact the maintainer to arrange a private reporting channel before disclosing details. Include the affected version or commit, relevant OS and firmware versions, minimal reproduction and impact. Redact secrets, serial numbers, MAC addresses, raw NVRAM and firmware dumps. Coordinate disclosure before publishing sensitive details.

## Firmware and privilege safety

- Run without root whenever possible; review privileged code and optional utilities before execution.
- Treat HII/IFR metadata and candidate storage locations as untrusted and potentially inapplicable. Generic HII and fan changes are previews only. The v0.4.24 experimental NumLock trial is restricted to the measured hardware, independently calibrated by the operator, and explicitly confirmed for each operation.
- Never bypass kernel protections or write raw firmware variables based on candidate identities. The reviewed external backend in the narrow physical trial temporarily changes the immutable flag as part of its normal write path; SiliconHelm verifies it restored, does not clear it itself, and never uses unsafe backend switches.
- Supported fwupd writes and runtime governor controls are separate; use explicit confirmation, supported settings and tested physical or out-of-band recovery.
- Diagnostic snapshots are sensitive, not restorable BIOS backups. Do not publish or import them.
- Report unsafe writes, ambiguous identity handling, parser crashes on malformed input, privilege escalation and data disclosure as security concerns.

The software is provided without warranty to the extent permitted by applicable law. See [LICENSE](LICENSE).
