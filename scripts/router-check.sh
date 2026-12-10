#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
mkdir -p evidence
sha256sum -c test/router-policy.sha256
python3 -m unittest discover -s test -p 'test_*.py'
python3 scripts/check_lean_sources.py Router Nftproof Site Examples Main.lean
lake build routergen Examples.Router.Tests Examples.Router.Oracle Router.Lemmas Router.IPv6Bits Router.FeatureMain
lake env lean --run Examples/Router/Tests.lean
lake env lean Examples/Router/Audit.lean > evidence/router-axioms.log
python3 scripts/check_axioms.py evidence/router-axioms.log
./scripts/router-generate.sh
diff -u test/golden/router.nft router.nft
lake env lean --run Router/FeatureMain.lean > evidence/router-ipv6-feature.nft
python3 scripts/router_negative.py
parent=$(readlink /proc/self/ns/net)
if [[ $(id -u) == 0 ]]; then ns=(-n); else ns=(-Urn); fi
for test in router_roundtrip.py router_packets.py router_effects.py; do
  unshare "${ns[@]}" env NFTPROOF_PARENT_NETNS="$parent" python3 "scripts/$test"
done
unshare "${ns[@]}" env NFTPROOF_PARENT_NETNS="$parent" python3 scripts/router_effects.py --reference
python3 - <<'PY'
import json
from pathlib import Path
def comparable(path):
    rows = json.loads(Path(path).read_text())
    for row in rows:
        if row["observed"] is not None:
            row["observed"].pop("sport")  # bounded allocator choices vary; checked separately
    return rows
assert comparable("evidence/router-effects.json") == comparable("evidence/router-effects-reference.json")
print("PASS: synthetic generated/reference effect agreement")
PY
echo "PASS: router checks; no host firewall changes"
