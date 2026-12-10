#!/usr/bin/env python3
"""Optional portable-Nix checks against a clean source snapshot."""
from pathlib import Path
import argparse
import json
import os
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument("operation", choices=["lock", "build", "gate", "module"])
args = parser.parse_args()
portable = root / ".tools/nix-portable"
if not portable.is_file():
    raise SystemExit("Run ./scripts/bootstrap-nix.sh first")
env = dict(os.environ, NP_LOCATION=os.environ.get("NFTPROOF_NIX_LOCATION", str(root / ".tools/nix-runtime")),
           NP_RUNTIME=os.environ.get("NFTPROOF_NIX_RUNTIME", "bwrap"))
base = [str(portable), "nix", "--extra-experimental-features", "nix-command flakes", "--option", "sandbox", "false"]
with tempfile.TemporaryDirectory(prefix="nix-source-", dir=root / ".tools") as tmp:
    source = Path(tmp) / "source"
    shutil.copytree(root, source, ignore=shutil.ignore_patterns(
        ".tools", ".lake", "evidence", ".git", "__pycache__", "main.nft", "router.nft", "result", "result-*"))
    # Never let Nix discover a parent Git tree for this untracked snapshot.
    ref = "path:" + str(source)
    if args.operation == "lock":
        subprocess.run(base + ["flake", "lock", ref], cwd=source, env=env, check=True)
        shutil.copyfile(source / "flake.lock", root / "flake.lock")
    elif args.operation == "build":
        subprocess.run(base + ["build", "--no-link", ref + "#router"], cwd=source, env=env, check=True)
        expr = 'builtins.readFile "${(builtins.getFlake "path:' + str(source) + '").packages.x86_64-linux.router}/router.nft"'
        p = subprocess.run(base + ["eval", "--impure", "--raw", "--expr", expr], cwd=source, env=env, check=True, stdout=subprocess.PIPE)
        (root / "evidence/nix-router.nft").write_bytes(p.stdout)
        assert p.stdout == (root / "router.nft").read_bytes(), "Nix/local output mismatch"
        print("PASS: Nix artifact matches local generation")
    elif args.operation == "gate":
        candidate = source / "Examples/Router/Ruleset.lean"
        text = candidate.read_text()
        assert "  rules := [" in text
        candidate.write_text(text.replace("  rules := [", "  rules := [\n    {conditions := [], action := .accept},", 1))
        p = subprocess.run(base + ["build", "--print-build-logs", "--no-link", ref + "#router"],
                           cwd=source, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (root / "evidence/nix-negative-proof.log").write_text(p.stdout)
        assert p.returncode != 0 and "Examples.Router.Proofs" in p.stdout, p.stdout
        print("PASS: unproved accept-all change fails inside Nix")
    else:
        expr = '''let
          f = builtins.getFlake "path:SOURCE";
          mk = enable: acknowledge: supplied: extra: f.inputs.nixpkgs.lib.nixosSystem {
            system = "x86_64-linux";
            modules = [ f.nixosModules.default ({...}: {
              system.stateVersion = "24.11"; boot.isContainer = true;
              networking.firewall.enable = false;
              services.nftproof.enable = enable;
              services.nftproof.acknowledgeReplacement = acknowledge;
              services.nftproof.rulesPackage = if supplied then f.packages.x86_64-linux.router else null;
            }) ] ++ extra;
          };
          cfg = mk true true true [];
          unapproved = mk true false true [];
          unconfigured = mk true true false [];
          disabled = mk false false false [];
          merged = mk true true true [ { networking.nftables.ruleset = "# extra unproved rules"; } ];
          rejected = pattern: c: builtins.any (a: !a.assertion && builtins.match pattern a.message != null) c.config.assertions;
        in {
          rules = cfg.config.networking.nftables.ruleset;
          toplevel = cfg.config.system.build.toplevel.drvPath;
          failedAssertions = map (a: a.message) (builtins.filter (a: !a.assertion) cfg.config.assertions);
          unapprovedBlocked = rejected ".*acknowledging.*" unapproved;
          unconfiguredBlocked = rejected ".*rulesPackage.*" unconfigured;
          disabled = !disabled.config.networking.nftables.enable;
          flushRuleset = cfg.config.networking.nftables.flushRuleset;
          mergeBlocked = rejected ".*merge.*" merged;
        }'''.replace("SOURCE", str(source))
        p = subprocess.run(base + ["eval", "--impure", "--json", "--expr", expr],
                           cwd=source, env=env, check=True, stdout=subprocess.PIPE)
        result = json.loads(p.stdout)
        (root / "evidence/nixos-module-eval.json").write_bytes(p.stdout)
        assert result["rules"] == (root / "router.nft").read_text()
        assert result["failedAssertions"] == [] and result["unapprovedBlocked"] and result["unconfiguredBlocked"]
        assert result["disabled"] and result["mergeBlocked"] and not result["flushRuleset"]
        assert result["toplevel"].endswith(".drv")
        print("PASS: NixOS module evaluation, explicit artifact/approval, no merge/global flush")
