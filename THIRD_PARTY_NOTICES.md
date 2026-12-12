# Third-party notices

SiliconHelm is licensed under GPL-3.0-or-later. It uses the Python standard library and Linux system interfaces and optionally invokes independently installed executables. None of these external tools, firmware images or proprietary binaries are bundled. Each external component remains governed by its own licence.

| Component | Upstream licence | Usage |
| --- | --- | --- |
| [Python](https://docs.python.org/3/license.html) | PSF License and applicable bundled notices | Runtime and standard library |
| [ncurses](https://invisible-island.net/ncurses/ncurses-license.html) | MIT-style permissive licence | OS-provided terminal library |
| [uefisettings](https://github.com/linuxboot/uefisettings) | BSD-3-Clause | Optional external HII backend |
| [fwupd](https://github.com/fwupd/fwupd/blob/main/COPYING) | LGPL-2.1; consult per-component notices | Optional external firmware backend |
| [dmidecode](https://github.com/mirror/dmidecode) | GPL-2.0-or-later | Optional external SMBIOS reader |
| [i2c-tools / decode-dimms](https://git.kernel.org/pub/scm/utils/i2c-tools/i2c-tools.git/) | GPL-2.0-or-later for decode-dimms; wider project includes LGPL-2.1-or-later components | Optional external SPD reader |
| [Linux kernel](https://www.kernel.org/doc/html/latest/process/license-rules.html) | GPL-2.0-only with applicable exceptions and per-file notices | Standard Linux interfaces |
| AMI AMISCE and OEM variants | Proprietary; vendor-specific terms | Optional external export tool, not supplied |

The native parser implements aspects of the [UEFI specification](https://uefi.org/specifications). Consult its applicable terms separately. SiliconHelm is independent of hardware and firmware vendors and is not endorsed by them.

These upstream references do not certify every downstream package or version. Before bundling tools or incorporating external source, review exact versions, provenance, licences, notices and distribution obligations. Obtain proprietary tools only from authorised sources. Never publish proprietary tools or private firmware dumps in this repository.

On Debian/Ubuntu, installed-package notices are normally under /usr/share/doc/<package>/copyright. For source-built tools inspect the exact upstream revision and dependency lockfile.
