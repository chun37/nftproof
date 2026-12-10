#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools/gitleaks
archive=.tools/gitleaks.tar.gz
if [[ ! -f "$archive" ]]; then
  curl -fL --retry 2 https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz -o "$archive"
fi
echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  $archive" | sha256sum -c -
tar -xzf "$archive" -C .tools/gitleaks
.tools/gitleaks/gitleaks version
