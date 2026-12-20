#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Only disposable virtual firmware files. Never point at host efivars or disks.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: run.sh UPSTREAM_QEMU_X64 EFI_BUILD OUTPUT_DIR' >&2; exit 2; }
guest=$(realpath "$1/guest")
sample=$(realpath "$1/driver-sample/DriverSample.efi")
binaries=$(realpath "$2")
out=$(realpath -m "$3")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
esp=$work/esp
mkdir -p "$esp/EFI/BOOT"
cp "$guest/usr/share/efi-shell-x64/shellx64.efi" "$esp/EFI/BOOT/BOOTX64.EFI"
cp "$sample" "$esp/DriverSample.efi"
cp "$binaries/SiliconHelm.efi" "$binaries/SiliconHelmLab.efi" "$esp/"
cp "$guest/usr/share/OVMF/OVMF_VARS_4M.fd" "$work/vars.fd"
code=$guest/usr/share/OVMF/OVMF_CODE_4M.fd
for phase in change verify-changed restore verify; do
  # Marker exists only in this disposable VM. No marker creation on host.
  commands=('fs0:' 'load fs0:\DriverSample.efi' 'setvar SiliconHelmLab -guid 60dacb02-27c1-4fa7-abe3-6ffbe83f754b -nv -bs =H53484c41423436' 'fs0:\SiliconHelm.efi' "fs0:\SiliconHelmLab.efi $phase")
  if [[ $phase == change ]]; then commands+=('fs0:\SiliconHelmLab.efi change'); fi
  commands+=('reset -s')
  printf '%s\r\n' "${commands[@]}" > "$esp/startup.nsh"
  rc=0
  timeout --foreground -k 10 600 qemu-system-x86_64 -machine q35 -accel tcg -cpu max \
    -nodefaults -no-user-config -no-reboot -display none -sandbox on -m 1024 -smp 2 \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code" \
    -drive "if=pflash,format=raw,unit=1,file=$work/vars.fd" \
    -drive "if=virtio,format=raw,readonly=on,file=fat:$esp" \
    -serial "file:$out/$phase.log" </dev/null || rc=$?
  # Preserve the actual guest console in the job log even when an assertion fails.
  if [[ -f "$out/$phase.log" ]]; then cat "$out/$phase.log"; fi
  if ((rc != 0)); then exit "$rc"; fi
  # Do not accept command echoes or a successful VM exit as proof.
  grep -F 'SH_DISCOVERY_OK' "$out/$phase.log"
  grep -Ei 'FormSet .* in package ' "$out/$phase.log"
  grep -E 'Packages=[1-9][0-9]* Mapped=[1-9][0-9]* ConfigAccess=[1-9][0-9]*' "$out/$phase.log"
  case "$phase" in
    change) grep -F 'SH_STORAGE_CORROBORATED value=18' "$out/$phase.log"; grep -F 'SH_STORAGE_CORROBORATED value=19' "$out/$phase.log"; grep -F 'SH_EXTRACT_OK value=18' "$out/$phase.log"; grep -F 'SH_CALLBACK_OK' "$out/$phase.log"; grep -F 'SH_CALLBACK_REJECT_OK' "$out/$phase.log"; grep -F 'SH_ROUTE_REJECT_OK' "$out/$phase.log"; grep -F 'SH_ROUTE_OK before=18 after=19' "$out/$phase.log"; grep -F 'SH_LAB_RESULT Success' "$out/$phase.log"; grep -F 'SH_LAB unexpected before=19 expected=18' "$out/$phase.log"; grep -F 'SH_EXPECTATION_REJECT_OK' "$out/$phase.log"; grep -F 'SH_LAB_RESULT Aborted' "$out/$phase.log"; [[ $(grep -Fc 'SH_ROUTE_OK before=18 after=19' "$out/$phase.log") == 1 ]];;
    verify-changed) grep -F 'SH_STORAGE_CORROBORATED value=19' "$out/$phase.log"; grep -F 'SH_EXTRACT_OK value=19' "$out/$phase.log"; grep -F 'SH_CHANGED_PERSISTENCE_OK' "$out/$phase.log"; grep -F 'SH_LAB_RESULT Success' "$out/$phase.log"; if grep -F 'SH_ROUTE_OK' "$out/$phase.log"; then exit 1; fi;;
    restore) grep -F 'SH_STORAGE_CORROBORATED value=19' "$out/$phase.log"; grep -F 'SH_STORAGE_CORROBORATED value=18' "$out/$phase.log"; grep -F 'SH_EXTRACT_OK value=19' "$out/$phase.log"; grep -F 'SH_CALLBACK_OK' "$out/$phase.log"; grep -F 'SH_CALLBACK_REJECT_OK' "$out/$phase.log"; grep -F 'SH_ROUTE_REJECT_OK' "$out/$phase.log"; grep -F 'SH_ROUTE_OK before=19 after=18' "$out/$phase.log"; grep -F 'SH_LAB_RESULT Success' "$out/$phase.log";;
    verify) grep -F 'SH_STORAGE_CORROBORATED value=18' "$out/$phase.log"; grep -F 'SH_EXTRACT_OK value=18' "$out/$phase.log"; grep -F 'SH_RESTORED_PERSISTENCE_OK' "$out/$phase.log"; grep -F 'SH_LAB_RESULT Success' "$out/$phase.log";;
  esac
done
