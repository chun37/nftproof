#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
mkdir -p evidence
python3 scripts/check_policy.py
lake build nftgen
# Atomic replacement: failed proof/build/generation cannot publish partial output.
tmp=$(mktemp ./main.nft.XXXXXX)
trap 'rm -f "$tmp"' EXIT
lake exe nftgen > "$tmp"
mv "$tmp" main.nft
echo "Generated $PWD/main.nft (NOT installed)"
