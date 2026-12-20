#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$(id -u)" -eq 0 ] || { echo 'Run with sudo after reviewing the source.' >&2; exit 1; }
cd -- "$(dirname -- "$0")"
install -d -o root -g root -m 0755 /usr/local/lib/siliconhelm
install -o root -g root -m 0644 siliconhelm.py siliconhelm_tui.py siliconhelm_ifr.py siliconhelm_monitor.py siliconhelm_firmware.py siliconhelm_native.py siliconhelm_controls.py siliconhelm_settings.py siliconhelm_evidence.py siliconhelm_config.py siliconhelm_runtime.py siliconhelm_snapshot.py siliconhelm_bootcheck.py siliconhelm_livebaseline.py siliconhelm_health.py siliconhelm_dependencies.py siliconhelm_access.py siliconhelm_trial.py siliconhelm_fields.py siliconhelm_writeplan.py siliconhelm_numlock.py /usr/local/lib/siliconhelm/
install -d -o root -g root -m 0755 /usr/local/bin
install -o root -g root -m 0755 bin/siliconhelm /usr/local/bin/siliconhelm
install -o root -g root -m 0644 launcher.py /usr/local/lib/siliconhelm/
# Install opt-in units without enabling or starting a service.
install -d -o root -g root -m 0755 /etc/systemd/system
install -o root -g root -m 0644 systemd/siliconhelm-boot-check.service systemd/siliconhelm-boot-check.timer /etc/systemd/system/
