#!/usr/bin/env python3
"""Proof-failure tests modify only disposable copies."""
from pathlib import Path
import shutil
import subprocess
import tempfile
root = Path(__file__).resolve().parent.parent
lake = shutil.which("lake")
assert lake
with tempfile.TemporaryDirectory(prefix="nftproof-negative-") as tmp:
    work = Path(tmp) / "source"
    shutil.copytree(root, work, ignore=shutil.ignore_patterns(
        ".tools", ".lake", "evidence", ".git", "__pycache__", "main.nft", "router.nft"))
    candidate = work / "Examples/Router/Ruleset.lean"
    text = candidate.read_text()
    for name, modified in [
        ("input-accept-all", text.replace("  rules := [", "  rules := [\n    {conditions := [], action := .accept},", 1)),
        ("guest-isolation", text.replace(
            '{conditions := [.iif ["guest0"], .oif ["mgmt0"]], action := .drop}',
            '{conditions := [.iif ["guest0"], .oif ["mgmt0"]], action := .accept}'))
    ]:
        assert modified != text
        candidate.write_text(modified)
        output = work / "router.nft"
        output.write_text("previous proved output\n")
        p = subprocess.run(["bash", "scripts/router-generate.sh"], cwd=work, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (root / "evidence" / (name + ".log")).write_text(p.stdout)
        assert p.returncode != 0 and "Examples.Router.Proofs" in p.stdout and "unsolved goals" in p.stdout, p.stdout
        assert output.read_text() == "previous proved output\n"
        print("PASS: " + name + " rejected; previous output retained")
    candidate.write_text(text)
    subprocess.run([lake, "build", "Examples.Router.Ruleset", "Router.Codegen"], cwd=work, check=True, stdout=subprocess.DEVNULL)
    (work / "Test/UnverifiedRouter.lean").write_text(
        "import Examples.Router.Ruleset\nimport Router.Codegen\n"
        "def bad := Router.Codegen.render Examples.Router.ruleset\n")
    p = subprocess.run([lake, "env", "lean", "Test/UnverifiedRouter.lean"], cwd=work, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert p.returncode != 0 and "Verified" in p.stdout, p.stdout
    print("PASS: unverified data rejected")
