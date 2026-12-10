#!/usr/bin/env python3
"""Local policy approval lock; CI also checks the PR's base revision."""
import hashlib
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
expected = (root / "test/policy.sha256").read_text().split()[0]
actual = hashlib.sha256((root / "Site/Policy.lean").read_bytes()).hexdigest()
if actual != expected:
    sys.exit("Policy.lean changed: human review required; do not auto-update the approval lock.")
if len(sys.argv) == 3 and sys.argv[1] == "--base":
    subprocess.run(["git", "diff", "--exit-code", sys.argv[2], "--", "Site/Policy.lean"],
                   cwd=root, check=True)
print("PASS: policy approval lock")
