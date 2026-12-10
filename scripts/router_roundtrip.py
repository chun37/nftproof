#!/usr/bin/env python3
"""Synthetic golden roundtrip only; no deployment access."""
from pathlib import Path
import copy
import json
import os
import subprocess
import router_import as compiler
from router_compare import normalize
root = Path(__file__).resolve().parent.parent
parent = os.environ.get("NFTPROOF_PARENT_NETNS")
if not parent or os.readlink("/proc/self/ns/net") == parent:
    raise SystemExit("Refusing nft writes outside a new netns")
def run(*args, **kwargs):
    p = subprocess.run(args, text=True, check=True, capture_output=True, **kwargs)
    return p.stdout
run("nft", "-c", "-f", "test/golden/router.nft")
run("nft", "-f", "test/golden/router.nft")
expected = json.loads(run("nft", "-j", "list", "ruleset"))
for _ in range(2):
    run("nft", "-c", "-f", "router.nft")
    run("nft", "-f", "router.nft")
    actual = json.loads(run("nft", "-j", "list", "ruleset"))
    assert normalize(actual) == normalize(expected)
print("PASS: synthetic golden check/load/reload roundtrip")
path = root / "evidence/SyntheticImport.lean"
path.write_text(compiler.generate(expected))
run("lake", "env", "lean", str(path))
print("PASS: strict JSON import compiles")
for statement in ({"queue": None}, {"jump": {"target": "unknown"}}, {"counter": None},
                  {"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}):
    bad = copy.deepcopy(expected)
    r = next(x["rule"] for x in bad["nftables"] if "rule" in x)
    r["expr"].insert(0, statement)
    try:
        compiler.compile_document(bad)
    except ValueError:
        continue
    raise AssertionError("unsupported expression silently accepted")
run("nft", "-c", "-f", "evidence/router-ipv6-feature.nft")
run("nft", "-f", "evidence/router-ipv6-feature.nft")
print("PASS: IPv6 CIDR fixture and fail-closed import")
