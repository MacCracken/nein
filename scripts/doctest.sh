#!/usr/bin/env bash
set -euo pipefail

# Documentation-example gate: build and run every example in src/.
#
# An example is a run of `# >>> <code>` lines at column 0, closed by
# `# === <N>`. `cyrius doctest <file>` joins the code, builds it as a program of
# its own, runs it, and compares the exit status with N. So an example includes
# what it uses (tests/doctest_prelude.cyr holds nein's modules) and ends with
# `syscall(SYS_EXIT, ...)`. A line `# text` between the two is taken as code.
#
# Two things the toolchain leaves to this script:
#   - `cyrius doctest` takes one file, so the files are walked and summed here;
#   - an example with no `# === N` line is dropped without a word: neither run
#     nor counted, exit 0. The examples are counted here from the source, and a
#     file whose count differs from what ran fails.
#
# Usage:
#   scripts/doctest.sh

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

command -v cyrius >/dev/null 2>&1 || { echo "cyrius not on PATH" >&2; exit 2; }

FAIL=0
total=0

for f in src/main.cyr src/lib/*.cyr; do
    # Examples as `cyrius doctest` starts them: a `# >>> ` line outside one.
    want=$(awk '
        index($0, "# >>> ") == 1 { if (!in_ex) { n++; in_ex = 1 } next }
        index($0, "# === ") == 1 { in_ex = 0; next }
        in_ex && index($0, "# ") == 1 { next }
        { in_ex = 0 }
        END { print n + 0 }' "$f")
    [ "$want" -gt 0 ] || continue

    status=0
    out=$(cyrius doctest "$f" 2>&1) || status=$?
    ran=$(printf '%s\n' "$out" | sed -n 's/^[0-9]* passed, [0-9]* failed (\([0-9]*\) total doc tests)$/\1/p')
    total=$((total + want))

    if [ "$status" -ne 0 ]; then
        echo "  FAIL: $f"
        printf '%s\n' "$out" | tail -20
        FAIL=1
    elif [ "${ran:-0}" -ne "$want" ]; then
        echo "  FAIL: $f holds $want examples and ${ran:-0} ran: one has no '# === N' line"
        FAIL=1
    else
        echo "  ok:   $f ($want)"
    fi
done

if [ "$total" -eq 0 ]; then
    echo "doctest: ERROR: no example found in src/" >&2
    exit 2
fi

echo ""
if [ "$FAIL" -eq 0 ]; then
    echo "doctest: PASS ($total examples)"
else
    echo "doctest: FAIL (see above)"
fi
exit $FAIL
