# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed entrypoint with an explicit, administrator-owned import path."""
import sys
sys.path.insert(0, '/usr/local/lib/siliconhelm')
import siliconhelm
import siliconhelm_tui
import siliconhelm_native
if len(sys.argv)==1 or sys.argv[1]=='tui':
    raise SystemExit(siliconhelm_tui.main(sys.argv[2:]))
if sys.argv[1]=='native':
    raise SystemExit(siliconhelm_native.main(sys.argv[2:]))
raise SystemExit(siliconhelm.main())
