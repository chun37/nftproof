#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
mkdir -p evidence
python3 scripts/check_policy.py
# No custom axioms, unchecked native_decide, or placeholder proofs in shipped Lean sources.
if rg -n '\b(sorry|admit|axiom|unsafe|native_decide)\b' Nftproof Site Main.lean; then
  echo "Forbidden proof escape hatch in trusted sources" >&2
  exit 1
fi
lake build nftgen modeltests Test.Oracle Test.Codegen Nftproof.Lemmas
lake exe modeltests
lake env lean Test/Audit.lean > evidence/axioms.log
python3 - <<'PY'
from pathlib import Path
s = Path("evidence/axioms.log").read_text()
# Only Lean's standard logical axioms; reject sorryAx and user-added axioms.
import re
match = re.search(r"depends on axioms: \[([^\]]*)\]", s)
assert match or "does not depend on any axioms" in s, s
used = set(x.strip() for x in match.group(1).split(",")) if match else set()
assert used <= {"propext", "Quot.sound", "Classical.choice"}, s
print("PASS: policy proof uses only standard Lean logical axioms")
PY
./scripts/generate.sh
diff -u test/golden/main.nft main.nft
lake env lean --run Test/Codegen.lean > evidence/features.nft
diff -u test/golden/features.nft evidence/features.nft
echo "PASS: 2 golden files"
python3 scripts/negative_tests.py
parent=$(readlink /proc/self/ns/net)
if [[ $(id -u) == 0 ]]; then
  unshare -n env NFTPROOF_PARENT_NETNS="$parent" python3 scripts/netns_test.py
else
  unshare -Urn env NFTPROOF_PARENT_NETNS="$parent" python3 scripts/netns_test.py
fi
echo "PASS: all checks; host firewall unchanged"
