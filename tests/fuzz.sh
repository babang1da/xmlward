#!/bin/sh
# Mutation fuzzing with the built-in fuzzer. Seeds: the W3C suite (if fetched) plus the hostile samples. Usage: tests/fuzz.sh [ITERATIONS] [RNG_SEED]
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here/..
iters=${1:-100000}; seed=${2:-1}
seeds=$(mktemp -d); trap 'rm -rf "$seeds"' EXIT
python3 "$here/gen_malicious.py" "$seeds/mal" >/dev/null
# the big generated files are not useful seeds
rm -f "$seeds"/mal/huge_* "$seeds"/mal/many_* "$seeds"/mal/deep_* "$seeds"/mal/unterminated* "$seeds"/mal/content_model*
i=0
if [ -d "$root/.conformance/xmlconf" ]; then
  for f in $(find "$root/.conformance/xmlconf" \( -name '*.xml' -o -name '*.ent' -o -name '*.dtd' \) -size -20k | head -3000); do i=$((i+1)); cp "$f" "$seeds/c$i.xml"; done
fi
TMPDIR=$seeds nice -n 10 "$root/bin/xmlward" fuzz "$seeds" "$iters" "$seed"
