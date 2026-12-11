#!/bin/sh
# PyPI namespace collision test: dw-mcp-core (ours, imports as `dw_core`) vs the
# unrelated third-party `dw-core` (DeskWatch, also ships a top-level `dw_core`).
# Each scenario runs in a throwaway container = blank environment.
#
#   sh bench/pypi_collision.sh            # needs docker and python:3.13-alpine
set -u
IMAGE="${IMAGE:-python:3.13-alpine}"
OURS="${OURS:-dw-mcp-core==0.1.2}"
THEIRS="${THEIRS:-dw-core==0.0.3}"
HERE="$(cd "$(dirname "$0")" && pwd)"

probe='
echo "-- pip list (dw*)"; pip list 2>/dev/null | grep -i "^dw"
echo "-- import dw_core"
python -c "import dw_core,os; print(dw_core.__file__); print(\"__version__ =\", getattr(dw_core, \"__version__\", None)); print(sorted(f for f in os.listdir(os.path.dirname(dw_core.__file__)) if f.endswith(\".py\")))" 2>&1 | tail -3
echo "-- import dw_core.cli / dw_core.models"
python -c "import dw_core.cli" >/dev/null 2>&1 && echo "dw_core.cli OK" || echo "dw_core.cli FAIL"
python -c "import dw_core.models" >/dev/null 2>&1 && echo "dw_core.models OK" || echo "dw_core.models FAIL"
echo "-- dwcore version"; dwcore version 2>&1 | tail -1
echo "-- dwcore e2e (q4 smoke)"; python /bench/q4.py --rounds 2 --warmup 1 --concurrency 4 --json 2>&1 | grep -E "\"verdict\"|Error|ERROR" | head -2
echo "-- pip check"; pip check 2>&1 | head -3
'
pipq="pip install -q --root-user-action=ignore --disable-pip-version-check"

run() {
  echo "=================== $1"
  docker run --rm -v "$HERE":/bench:ro "$IMAGE" sh -c "$2" 2>&1 | grep -v -E "^\[notice\]|^$"
}

run "A. $OURS, then $THEIRS" "$pipq $OURS && $pipq $THEIRS; $probe"
run "B. $THEIRS, then $OURS" "$pipq $THEIRS && $pipq $OURS; $probe"
run "C. A, then pip uninstall dw-core" "$pipq $OURS && $pipq $THEIRS && pip uninstall -q -y dw-core; $probe"
run "D. $OURS alone (control)" "$pipq $OURS; $probe"
