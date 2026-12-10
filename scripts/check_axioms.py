#!/usr/bin/env python3
"""Check every #print axioms line, not just the first declaration."""
from pathlib import Path
import re
import sys
text = Path(sys.argv[1]).read_text()
lines = [line for line in text.splitlines() if "axioms" in line]
assert lines, text
for line in lines:
    match = re.search(r"depends on axioms: \[([^\]]*)\]", line)
    assert match or "does not depend on any axioms" in line, line
    used = set(x.strip() for x in match.group(1).split(",")) if match else set()
    assert used <= {"propext", "Quot.sound", "Classical.choice"}, line
print(f"PASS: {len(lines)} proof roots use only standard Lean logical axioms")
