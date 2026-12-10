#!/usr/bin/env python3
"""Build independent temporary copies; never mutate the working ruleset."""
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
lake = shutil.which("lake")
assert lake
with tempfile.TemporaryDirectory(prefix="nftproof-negative-") as tmp:
    work = Path(tmp) / "project"
    shutil.copytree(root, work, ignore=shutil.ignore_patterns(
        ".tools", ".lake", "evidence", ".git", "__pycache__", "main.nft"))
    rules = work / "Site/Ruleset.lean"
    original = rules.read_text()
    cases = {
        "wan-hole": original.replace("rules := [", "rules := [\n      {verdict := .accept},", 1),
        "dns-blocked": original.replace("rules := [", "rules := [\n      {verdict := .drop},", 1),
        "guest-hole": original.replace(
            "{ iif := some .guest, oif := some .mgmt, verdict := .drop }",
            "{ iif := some .guest, oif := some .mgmt, verdict := .accept }"),
    }
    for name, text in cases.items():
        assert text != original
        rules.write_text(text)
        output = work / "main.nft"
        output.write_text("previous verified output sentinel\n")
        p = subprocess.run(["bash", "scripts/generate.sh"], cwd=work,
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (root / "evidence" / (name + ".log")).write_text(p.stdout)
        assert p.returncode != 0 and "Site.Proofs" in p.stdout and "unsolved goals" in p.stdout, p.stdout
        assert output.read_text() == "previous verified output sentinel\n"
        print("PASS: proof rejects " + name + "; previous output preserved")
    rules.write_text(original)
    (work / "Test/Unverified.lean").write_text(
        "import Site.Ruleset\nimport Nftproof.Codegen.Nft\n"
        "def bad := Nftproof.Codegen.renderVerified "
        '⟨"wan0", "lan0", "guest0", "mgmt0"⟩ Site.ruleset\n')
    subprocess.run([lake, "build", "Site.Ruleset", "Nftproof.Codegen.Nft"], cwd=work, check=True,
                   stdout=subprocess.DEVNULL)
    p = subprocess.run([lake, "env", "lean", "Test/Unverified.lean"], cwd=work,
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (root / "evidence/unverified.log").write_text(p.stdout)
    assert p.returncode != 0 and "VerifiedRuleset" in p.stdout, p.stdout
    print("PASS: raw Ruleset rejected by generator type")
    policy = work / "Site/Policy.lean"
    policy.write_text(policy.read_text() + "\n-- unapproved change\n")
    p = subprocess.run(["python3", "scripts/check_policy.py"], cwd=work,
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert p.returncode != 0 and "human review" in p.stdout
    print("PASS: unapproved policy modification rejected")
    # Counterexample from a deliberately false bitvector statement.
    (work / "Test/Counterexample.lean").write_text(
        "import Std.Tactic.BVDecide\n"
        "example (p : BitVec 16) : p ≠ 22 := by bv_decide\n")
    p = subprocess.run([lake, "env", "lean", "Test/Counterexample.lean"], cwd=work,
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (root / "evidence/counterexample.log").write_text(p.stdout)
    assert p.returncode != 0 and "counterexample" in p.stdout and "22" in p.stdout, p.stdout
    print("PASS: bv_decide returns port-22 counterexample")
