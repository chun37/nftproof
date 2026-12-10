# Trust boundary

Lean checks proofs of propositions about the model.
It does not check that the proposition captures an operator's intent or that the model equals the entire Linux network stack.

Trusted/reviewed components include:
- Policy statements and their assumptions.
- Packet abstraction, first-match semantics and effect models.
- JSON import and nftables generation.
- Build configuration, executable entry points and site/interface bindings.
- Lean's kernel and permitted standard logical axioms.

## Effects

Matches cannot inspect the modeled mark, MSS or helper-request state, so the verdict projection can ignore those nonterminal effects.
The separate effect evaluator records them up to a terminal rule.
MSS is a downward clamp; it neither increases a smaller advertised value nor adds a missing option.

Helper requests do not prove actual helper attachment.
Hook timing, kernel implementation and full application exchanges require separate validation.

NAT action evaluation represents the selected specification for an IPv4 first packet, not conntrack's allocation or reverse translation.
Observe the family boundary when evaluating a NAT table.

## Tests are evidence, not exhaustive proofs

Golden tests detect renderer drift.
Netns roundtrips check kernel-accepted output.
Packet differential tests cover selected concrete packets and states, not all Linux behavior.
Some IPv6 extension headers are tested, but arbitrary chains and fragmentation are not exhaustively modeled.

A namespace guard prevents accidental host rule writes, but is not a security sandbox for untrusted source code.
Run third-party changes only in a disposable environment.

## Policy changes

Hash files detect unexpected local policy modifications.
They can be changed by a contributor and are not cryptographic approval signatures.
Require code review and branch protection for policies, model, generator, importer and build/CI configuration.
Meaningful guarantees depend on a meaningful predicate; packaging a ruleset with a proof of True provides no security policy.
