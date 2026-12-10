import Std
namespace Nftproof

/-- 'other' represents every interface not listed in the site mapping. -/
inductive Iface where
  | wan | lan | guest | mgmt | other
  deriving DecidableEq, Repr

/-- All IPv4 protocols, with unsupported numbers grouped under 'other'. -/
inductive Proto where
  | tcp | udp | icmp | other
  deriving DecidableEq, Repr

inductive CtState where
  | new | established | related | invalid | untracked
  deriving DecidableEq, Repr

structure Cidr where
  addr : BitVec 32
  len : Fin 33
  deriving DecidableEq, Repr

structure Packet where
  iif : Iface
  oif : Option Iface := none
  proto : Proto
  saddr : BitVec 32 := 0
  daddr : BitVec 32 := 0
  /-- Absent for non-transport packets or unavailable transport headers. -/
  dport : Option (BitVec 16) := none
  ct : CtState := .new
  deriving Repr

inductive Verdict where
  | accept | drop
  deriving DecidableEq, Repr

inductive PortMatch where
  | single (p : BitVec 16)
  | range (lo hi : BitVec 16)
  deriving DecidableEq, Repr

structure Rule where
  iif : Option Iface := none
  oif : Option Iface := none
  proto : Option Proto := none
  saddr : Option Cidr := none
  daddr : Option Cidr := none
  dport : Option PortMatch := none
  ct : Option (List CtState) := none
  verdict : Verdict
  deriving Repr

structure Chain where
  policy : Verdict := .drop
  rules : List Rule := []
  deriving Repr

/-- Fixed hooks prevent accidentally swapping names or hook kinds. -/
structure Ruleset where
  input : Chain
  forward : Chain
  deriving Repr

structure VerifiedRuleset (P : Ruleset → Prop) where
  rs : Ruleset
  proof : P rs

end Nftproof
