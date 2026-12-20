#!/usr/bin/env bash
# Build the xmlward binary with the pinned Rattle toolchain (O3). Output: bin/xmlward
# Usage: scripts/build.sh [TOOLCHAIN_DIR]     XW_UNPROVED=1 skips the proof check (faster build)   XW_THREADS=2 compiler threads
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
tc=${1:-${RATTLE_HOME:-$HOME/.local/share/xmlward-toolchain/rattle}}
mkdir -p "$here/bin"
mode=--proved; [ -z "${XW_UNPROVED:-}" ] || mode=--unproved
env -i PATH=/usr/bin:/bin HOME=/tmp/xmlward-build-home RATTLE_HOME="$tc" \
  "$tc/bin/rattle-run" $mode --threads "${XW_THREADS:-2}" --release --build-only --name xmlward -o "$here/bin/xmlward" "$here" 2>&1 | grep -v '^note: this build checks no proof' || true
ls -l "$here/bin/xmlward"
