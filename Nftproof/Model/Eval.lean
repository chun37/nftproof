import Nftproof.Model.Cidr
namespace Nftproof
def optionalMatch (m : Option α) (test : α → Bool) : Bool :=
  match m with
  | none => true
  | some a => test a

def PortMatch.contains : PortMatch → BitVec 16 → Bool
  | .single p, v => v == p
  | .range lo hi, v => decide (lo.toNat ≤ v.toNat ∧ v.toNat ≤ hi.toNat)

def Rule.applies (r : Rule) (p : Packet) : Bool :=
  optionalMatch r.iif (· == p.iif) &&
  optionalMatch r.oif (fun i => p.oif == some i) &&
  optionalMatch r.proto (· == p.proto) &&
  optionalMatch r.saddr (·.contains p.saddr) &&
  optionalMatch r.daddr (·.contains p.daddr) &&
  optionalMatch r.dport (fun m =>
    (p.proto == .tcp || p.proto == .udp) &&
    match p.dport with
    | none => false
    | some v => m.contains v) &&
  optionalMatch r.ct (fun states => states.contains p.ct)

def evalRules (policy : Verdict) : List Rule → Packet → Verdict
  | [], _ => policy
  | r :: rs, p => if r.applies p then r.verdict else evalRules policy rs p

def Chain.eval (c : Chain) (p : Packet) : Verdict :=
  evalRules c.policy c.rules p
end Nftproof
