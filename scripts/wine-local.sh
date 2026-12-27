#!/usr/bin/env bash
# Run a Windows PE with the user-local Wine extracted from Kali packages.
# No root privileges are required; override via CYBERSTRIKE_WINE_ROOT/WINEPREFIX.
set -euo pipefail

root="${CYBERSTRIKE_WINE_ROOT:-$HOME/.local/share/cyberstrike/wine-root}"
prefix="${WINEPREFIX:-$HOME/.local/share/cyberstrike/wineprefix2}"
wine="$root/usr/lib/x86_64-linux-gnu/wine/wine"

if [[ ! -x "$wine" ]]; then
  echo "wine-local: missing $wine" >&2
  exit 1
fi

export WINEPREFIX="$prefix"
export WINEDEBUG="${WINEDEBUG:--all}"
exec "$wine" "$@"
