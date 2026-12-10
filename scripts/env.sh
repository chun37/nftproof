#!/usr/bin/env bash
# Source from a script which has already changed to the project root.
if [[ -x "$PWD/.tools/lean-4.19.0-linux/bin/lake" ]]; then
  export PATH="$PWD/.tools/lean-4.19.0-linux/bin:$PATH"
fi
command -v lake >/dev/null || { echo "Run ./scripts/bootstrap.sh first" >&2; exit 1; }
