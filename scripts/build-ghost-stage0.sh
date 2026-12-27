#!/usr/bin/env bash
# Build the lab native Windows x64 Ghost Stage-0 loader with mingw-w64.
set -euo pipefail
cd "$(dirname "$0")/.."
CC="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
OUT="${1:-bin/stage0.exe}"
mkdir -p "$(dirname "$OUT")"
"$CC" -O2 -Wall -Wextra -fno-ident -fno-asynchronous-unwind-tables \
  -o "$OUT" implant/ghost/stage0/stage0.c -lbcrypt
echo "built $OUT"
