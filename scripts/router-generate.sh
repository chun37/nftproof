#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
sha256sum -c test/router-policy.sha256
lake build routergen
tmp=$(mktemp ./router.nft.XXXXXX)
trap 'rm -f "$tmp"' EXIT
lake exe routergen > "$tmp"
mv "$tmp" router.nft
echo "Generated synthetic router.nft (NOT installed)"
