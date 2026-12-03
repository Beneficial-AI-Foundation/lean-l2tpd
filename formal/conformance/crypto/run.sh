#!/bin/sh
# Crypto conformance: Lean (SRC/LEAN/CODE/L2TPD/Crypto) vs Python reference libraries.
# Usage: formal/conformance/crypto/run.sh [seed] [outdir]
# Needs Docker (for the pinned Python reference) and lake.
set -eu
cd "$(dirname "$0")/../../.."
SEED="${1:-20261130}"
OUT="${2:-.agent-state/conformance-crypto/local/conformance}"
mkdir -p "$OUT"
docker run --rm -v "$PWD/formal/conformance/crypto:/h:ro" -v "$PWD/$OUT:/out" python:3.12-slim \
  sh -c "pip install -q --root-user-action=ignore pycryptodome==3.21.0 && python -I /h/reference.py gen $SEED /out"
lake build L2TPD >/dev/null
lake env lean --run SRC/LEAN/CODE/L2TPDConformance/Driver.lean < "$OUT/cases.tsv" > "$OUT/lean.tsv"
python3 -I formal/conformance/crypto/reference.py compare "$OUT"
