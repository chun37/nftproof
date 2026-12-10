#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools evidence
if [[ ! -f .tools/nix-portable ]]; then
  curl -fL --retry 2 https://github.com/DavHau/nix-portable/releases/download/v012/nix-portable-x86_64 -o .tools/nix-portable
fi
echo 'b409c55904c909ac3aeda3fb1253319f86a89ddd1ba31a5dec33d4a06414c72a  .tools/nix-portable' | sha256sum -c -
chmod +x .tools/nix-portable
NP_LOCATION="$PWD/.tools/nix-runtime" NP_RUNTIME=bwrap .tools/nix-portable nix --version
