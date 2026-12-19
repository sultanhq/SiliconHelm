#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
mode=${1-}
case "$mode" in discovery|lab) ;; *) echo 'usage: build.sh discovery|lab OUTPUT_DIR' >&2; exit 2;; esac
[[ $# == 2 ]]
src=$(realpath "$(dirname "$0")")
out=$(realpath -m "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet --depth 1 --branch edk2-stable202608 https://github.com/tianocore/edk2.git "$work/edk2"
cd "$work/edk2"
[[ $(git rev-parse HEAD) == 2970e5699ba6267f3384ffab20f96647578aebc8 ]]
git submodule update --quiet --init --depth 1 BaseTools/Source/C/BrotliCompress/brotli MdePkg/Library/MipiSysTLib/mipisyst MdeModulePkg/Library/BrotliCustomDecompressLib/brotli
jobs=${JOBS:-$(nproc)}
make -C BaseTools/Source/C -j "$jobs"
mkdir -p MdeModulePkg/Application/SiliconHelm
if [[ $mode == discovery ]]; then name=SiliconHelm; else name=SiliconHelmLab; fi
cp "$src/$name.c" "$src/$name.inf" MdeModulePkg/Application/SiliconHelm/
python3 - "$name" <<'PY'
from pathlib import Path
import sys
path = Path("MdeModulePkg/MdeModulePkg.dsc")
source = path.read_text()
anchor = "[Components]\n"
if source.count(anchor) != 1:
    raise SystemExit("Unexpected pinned EDK2 DSC component section")
path.write_text(source.replace(anchor, anchor + "  MdeModulePkg/Application/SiliconHelm/" + sys.argv[1] + ".inf\n"))
PY
# Normalize compiler ISA to baseline x86-64, like the upstream fixture build.
cat >>MdeModulePkg/MdeModulePkg.dsc <<'EOF'

[BuildOptions]
  GCC:*_*_X64_CC_FLAGS = -march=x86-64
  GCC:*_*_X64_DLINK_FLAGS = -march=x86-64
EOF
set -- && set +u
. ./edksetup.sh
set -u
build -a X64 -t GCC -b RELEASE -n "$jobs" -p MdeModulePkg/MdeModulePkg.dsc -m "MdeModulePkg/Application/SiliconHelm/$name.inf"
mkdir -p "$out"
cp "Build/MdeModule/RELEASE_GCC/X64/$name.efi" "$out/"
cp License.txt "$out/EDK2-License.txt"
