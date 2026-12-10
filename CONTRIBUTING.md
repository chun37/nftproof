# Contributing

1. Run both test suites in a disposable Linux environment.
2. Keep policy statements separate from rule data and proofs.
3. If a policy or its hash lock changes, explain the intended semantic change for human review.
4. Add a negative proof test and kernel fixture when introducing a new match or effect.
5. Never commit deployment configuration, captures, generated local artifacts, credentials or real network topology.

All examples must be synthetic. Use RFC 5737 IPv4 and RFC 3849 IPv6 documentation addresses.
Do not replace a failing proof with an additional assumption or an unchecked proof mechanism.
Standard Lean logical axioms are audited, and source lint rejects proof placeholders.

Private site projects should live outside this repository, depend on the generic libraries, and own their policies, proofs, Nix configuration and rollback procedures.
Do not copy a real deployment into a public fixture, even with addresses partially redacted.

The main test scripts never install rules in the host network namespace.
Keep this invariant when extending tests.
A restricted user-namespace environment must fail clearly, not silently skip kernel verification.

Pull requests should describe what the model proves, what the packet tests observe, and what remains in the trusted computing base.
