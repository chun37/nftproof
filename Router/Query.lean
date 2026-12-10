import Router.Model
namespace Router
/-- Missing chains fail closed. Family boundaries are explicit at lookup. -/
def findChain (rs : Ruleset) (family : Family) (table name : String) : Chain :=
  ((rs.find? (fun t => t.family == family && t.name == table)).bind
    (fun t => t.chains.find? (fun c => c.name == name))).getD
      {name := name, hook := .input, kind := .filter, priority := 0, policy := .drop, rules := []}
/-- Selected first-packet IPv4 NAT action, not a conntrack allocator/reverse map. -/
def natEval (rs : Ruleset) (table name : String) (p : Packet) : NatDecision :=
  if p.family == .v4 then evalNat (findChain rs .ip table name).rules p else .unchanged
end Router
