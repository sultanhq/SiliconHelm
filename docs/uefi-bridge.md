# Native UEFI bridge (0.4.6)

The hardware-facing x86-64 application inventories HII package lists and maps
each to its associated driver and ConfigAccess method availability. It also
reports bounded IFR form-set GUIDs associated with each package list. It never
calls arbitrary vendor ExtractConfig, RouteConfig or Callback methods, never
changes EFI variables, and does not modify boot configuration. Package GUIDs
are package-list identities, not form-set or question identities. Method
presence is not evidence that a target store or operation is supported.

The separately compiled **lab-only** binary targets the pinned EDK2 DriverSample
fixture and requires the disposable lab marker. It uses ConfigRouting
ExtractConfig and RouteConfig to read and alter one fixture field. It calls the
documented standard-default callback on question 0x1240, checks rejection of
an unknown question and an unknown configuration-store GUID, verifies no
fixture mutation on routing rejection, and verifies restoration after reboot. These are genuine
protocol calls, not proof of a complete browser change/submit lifecycle.
The lab marker is a guard against accidental use, not authentication.
Never copy the lab executable to physical hardware; it is not published as an
artifact. The hardware-facing binary does not contain the lab write code.

The next hardware step is a locally supervised, read-only EFI shell inventory
with a verified recovery route. No automatic boot entry changes, no unattended
reboot, and no enabling/disabling Secure Boot for this experiment. The app is
unsigned; firmware may refuse it. Do not assume the Linux HII export maps
directly to a boot-service handle. AMI ExtractConfig must first be scoped to a
verified non-secret store and range; do not dump all configuration or invoke
arbitrary callbacks. The current release does not implement that hardware read,
a Linux-to-UEFI request queue, or any physical HII write path.

## Physical inventory acceptance (v0.4.6)

A supervised physical smoke test on MSI H410M-A PRO / AMI at commit
`5083d9845835fcbce09bd99bb620d5349395ae07` returned ConfigRouting Success,
14 packages, four mapped packages and four ConfigAccess interfaces and
`SH_DISCOVERY_OK`. Four form-set GUIDs were printed. This establishes inventory
execution, not successful extraction or application of settings. No physical
write was attempted. Raw discovery output stays private.

For v0.4.7, investigate Linux runtime discovery first instead of requiring
another USB boot. Only add further UEFI protocol work for capabilities that
cannot be established via the Linux backend. The EFI app remains an inventory
only application; there is no new arbitrary vendor method invocation.
