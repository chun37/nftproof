# NixOS integration

The library and examples are separate from a deployment.
Keep private site code in another project and give that project its own policy, proof-carrying generator and Nix build.

The module's `services.nftproof.enable` and `acknowledgeReplacement` default to false.
`rulesPackage` defaults to null.
This prevents accidental installation of a bundled synthetic configuration.

A deployment must supply:
- A reviewed package exposing the intended .nft artifact.
- The artifact's file name via `rulesFile` (default router.nft).
- Explicit replacement acknowledgment.
- A reconciled/disabled built-in firewall, with no other merged ruleset inputs.
- A deployment-specific rollback plan and out-of-band access.

The module sets `networking.nftables.flushRuleset = false`.
The typed generator destroys/recreates only its declared tables.
Review table ownership before use: a generic table name could still collide with another service.

Portable Nix uses bubblewrap by default and installs only beneath .tools/.
Standard Nix users can build the flake directly; .tools and other caches are ignored by Git.
The portable wrapper copies a clean source snapshot before evaluating a path flake.

The module test evaluates a minimal container-style NixOS toplevel derivation.
It verifies disabled defaults, explicit artifact requirements, acknowledgment, rejection of mixed legacy rules, and no global flush.
It does not demonstrate boot, connectivity or safe activation on any real router.
