#!/usr/bin/env python3
"""Reject proof escape-hatch tokens outside Lean strings and nested comments.
This is a lint, not a sandbox; #print axioms and review remain necessary.
"""
from pathlib import Path
import re
import sys

def code_only(text):
    out, i, depth = [], 0, 0
    while i < len(text):
        if depth:
            if text.startswith("/-", i):
                depth += 1
                i += 2
            elif text.startswith("-/", i):
                depth -= 1
                i += 2
            else:
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        elif text.startswith("--", i):
            end = text.find("\n", i)
            if end < 0:
                break
            out.append("\n")
            i = end + 1
        elif text.startswith("/-", i):
            depth = 1
            i += 2
        elif text[i] == '"':
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(" ")
        else:
            out.append(text[i])
            i += 1
    return "".join(out)

assert "sorry" not in code_only('-- sorry\n"unsafe" /- axiom /- sorry -/ -/')
assert "sorry" in code_only("example : True := by sorry")
for arg in sys.argv[1:]:
    path = Path(arg)
    files = path.rglob("*.lean") if path.is_dir() else [path]
    for file in files:
        match = re.search(r"\b(sorry|admit|axiom|unsafe|native_decide)\b", code_only(file.read_text()))
        if match:
            sys.exit(f"Forbidden proof token in {file}: {match.group()}")
print("PASS: trusted Lean sources have no proof escape-hatch tokens")
