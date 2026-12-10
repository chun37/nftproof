# nftproof

Proof-carrying nftables generation with **Lean 4**.

Write a policy as propositions, supply a ruleset and its proofs, then generate nftables text.
The supplied examples use documentation-only addresses and an entirely synthetic topology.
**They are not production firewall configurations.**

## Quick start

Linux x86_64, Lean 4.19.0; no Mathlib dependency.

```sh
./scripts/bootstrap.sh       # pinned official Lean binary, installed under .tools/
./scripts/router-generate.sh
less router.nft
```

Generation builds the policy proofs before atomically replacing the output.
A failed build leaves the previous file in place: check the exit status, not just file existence.
No command above installs rules.

## Test

Required tools: Bash, Python 3, ripgrep, iproute2, nftables, util-linux (unshare), tar, zstd, curl.
Kernel tests require Linux nftables, conntrack, veth and network namespaces.

```sh
./scripts/check.sh           # smaller IPv4 example
./scripts/router-check.sh    # dual-stack router example and effects
```

Each suite usually takes 20–40 seconds.
Kernel checks create disposable network namespaces and fail rather than load rules into the host namespace.
Unprivileged user namespaces must be enabled, or run the suites as root; the root path still unshares the network namespace first.
Tests do not connect to routers, real interfaces or external hosts.

The suites cover:
- Kernel-checked policy proofs, bitvector CIDR lemmas and standard-axiom audits.
- Golden generation, syntax checks, actual load/reload and strict JSON-import checks.
- Deliberately unsafe rules that must fail proofs, plus rejection of unverified inputs.
- IPv4/IPv6 input, forward and output packets, extension-header examples and all five observed conntrack states.
- Bounded SNAT, DNAT, masquerade, marks, fixed source ports and bidirectional MSS limits.

The advanced packet test separates filtering from NAT, then separate integration cases exercise all generated tables together.
Randomized choices use fixed seeds; NAT allocation is checked against its allowed range rather than a particular allocated port.
TFTP helper declaration/request is supported, but helper attachment and complete TFTP/PXE sessions are **not** claimed as verified.

## Layout

| Path | Purpose |
|---|---|
| `Router/` | Reusable dual-stack packet model, evaluator, typed generator, query helpers and lemmas |
| `Examples/Router/` | Synthetic router rules, nine policy propositions, proofs and tests |
| `Nftproof/` | Small IPv4 model and generator |
| `Site/` | Small synthetic IPv4 example |
| `test/golden/` | Expected generated output |

Start with [Examples/Router/Policy.lean](Examples/Router/Policy.lean), then [Ruleset.lean](Examples/Router/Ruleset.lean).
The generator accepts `Router.Verified P`, not raw ruleset data.
The executable uses `Verified Examples.Router.Policy`.
Proofs are erased at runtime; they are checked during compilation.

Both `nftgen` and `routergen` are default `lake build` targets.
The small IPv4 example explicitly drops non-IPv4 packets; the advanced example handles both families.

## Nix and NixOS

```sh
nix build .#router           # synthetic dual-stack example
nix build .#example          # small IPv4 example
```

The flake pins Lean and nixpkgs.
The optional portable-Nix workflow avoids copying local caches into the source:

```sh
./scripts/bootstrap-nix.sh
python3 scripts/nix-local.py build
python3 scripts/nix-local.py gate
python3 scripts/nix-local.py module
```

`gate` checks that an accept-all modification fails inside the Nix derivation.
`module` evaluates a minimal NixOS toplevel derivation; it does not build or boot an OS.

The NixOS module is **disabled by default**, has no default deployment artifact, and requires an explicitly supplied `rulesPackage` plus `acknowledgeReplacement`.
Do not enable it with bundled examples on a real machine.
It rejects legacy ruleset merging and disables NixOS's global ruleset flush.
See [docs/nixos.md](docs/nixos.md) before integrating a separately reviewed site project.

## Scope and trust

Supported: IPv4/IPv6 CIDRs, interface-name lists, L4 and immediate-header protocols, source/destination ports and ranges, conntrack states, TCP flags, accept/drop, fixed base hooks, IPv4 NAT action selection, marks, MSS and helper requests.
The strict offline JSON importer rejects unknown operators and actions; it is not a general nftables parser.
Rate limits, counters, logging, sets/maps with dynamic state, jump/goto and arbitrary expressions are not implemented.

**A proof establishes the stated policy in the Lean model, not the correctness of Linux or of your network.**
Review policy assumptions, model, generator, importer, interface bindings and build inputs.
NAT models select translation specifications; they do not model the allocator, reverse mappings or all conntrack transitions.
Fragmentation and arbitrary IPv6 extension-header sequences are not exhaustively covered.
External chains, routing, tunneling and host services remain outside the proof.

Choosing `P := True` or rewriting the generator can bypass meaningful policy requirements; the API is not a sandbox.
Hash locks are review prompts, not signatures or substitutes for branch protection.
See [docs/trust.md](docs/trust.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE).
