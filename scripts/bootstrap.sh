#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools evidence
archive=.tools/lean.tar.zst
if [[ ! -f "$archive" ]]; then
  curl -fL --retry 2 https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst -o "$archive"
fi
echo "6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe  $archive" | sha256sum -c -
if [[ ! -x .tools/lean-4.19.0-linux/bin/lake ]]; then
  tar --zstd -xf "$archive" -C .tools
fi
.tools/lean-4.19.0-linux/bin/lean --version
