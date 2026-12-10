import Nftproof.Model.Cidr

namespace Router
open Nftproof (Cidr CtState PortMatch Verdict)
inductive IP where
  | v4 | v6
  deriving DecidableEq, Repr

structure Cidr6 where
  addr : BitVec 128
  len : Fin 129
  deriving Repr

def Cidr6.network (c : Cidr6) : BitVec 128 :=
  c.addr &&& ((BitVec.allOnes 128) <<< (128 - c.len.val))
def Cidr6.contains (c : Cidr6) (a : BitVec 128) : Bool :=
  (a &&& ((BitVec.allOnes 128) <<< (128 - c.len.val))) == c.network

/-- A match-relevant packet view. ct state is supplied by the kernel, not inferred. -/
structure Packet where
  family : IP := .v4
  iif : String := ""
  oif : String := ""
  l4proto : BitVec 8 := 17
  /-- Immediate IPv4 protocol / IPv6 next-header, not the final extension-header protocol. -/
  nextHeader : BitVec 8 := 17
  src4 : BitVec 32 := 0
  dst4 : BitVec 32 := 0
  src6 : BitVec 128 := 0
  dst6 : BitVec 128 := 0
  transport : Bool := true
  sport : BitVec 16 := 0
  dport : BitVec 16 := 0
  ct : CtState := .new
  flags : BitVec 8 := 0
  deriving Repr

inductive Transport where
  | tcp | udp | any
  deriving DecidableEq, Repr

inductive Condition where
  | iif (names : List String)
  | oif (names : List String)
  /-- nft 'iif/oif' resolves a device index at load time. Model assumes no renaming/replacement. -/
  | iifIndex (name : String)
  | oifIndex (name : String)
  | family (ip : IP)
  | proto (values : List (BitVec 8))
  | next (ip : IP) (values : List (BitVec 8))
  | src4 (nets : List Cidr)
  | dst4 (nets : List Cidr)
  | src6 (nets : List Cidr6)
  | dst6 (nets : List Cidr6)
  | port (kind : Transport) (source : Bool) (values : List PortMatch)
  | ct (states : List CtState)
  | tcpFlags (mask value : BitVec 8)
  deriving Repr

def portContains : PortMatch → BitVec 16 → Bool
  | .single a, b => a == b
  | .range lo hi, b => decide (lo.toNat ≤ b.toNat ∧ b.toNat ≤ hi.toNat)

def Condition.matches (p : Packet) : Condition → Bool
  | .iif names => names.contains p.iif
  | .oif names => names.contains p.oif
  | .iifIndex name => p.iif == name
  | .oifIndex name => p.oif == name
  | .family ip => p.family == ip
  | .proto ns => ns.contains p.l4proto
  | .next ip ns => p.family == ip && ns.contains p.nextHeader
  | .src4 nets => p.family == .v4 && nets.any (·.contains p.src4)
  | .dst4 nets => p.family == .v4 && nets.any (·.contains p.dst4)
  | .src6 nets => p.family == .v6 && nets.any (·.contains p.src6)
  | .dst6 nets => p.family == .v6 && nets.any (·.contains p.dst6)
  | .port kind src values =>
      p.transport &&
      (match kind with
       | .tcp => p.l4proto == 6
       | .udp => p.l4proto == 17
       | .any => p.l4proto == 6 || p.l4proto == 17) &&
      values.any (fun m => portContains m (if src then p.sport else p.dport))
  | .ct states => states.contains p.ct
  | .tcpFlags mask value => p.transport && p.l4proto == 6 && (p.flags &&& mask) == value

inductive Action where
  | accept | drop
  | snat (addr : BitVec 32) (ports : Option PortMatch)
  | dnat (addr : BitVec 32) (port : Option (BitVec 16))
  | masquerade
  | mark (value : BitVec 32)
  | mss (value : BitVec 16)
  | helper (name : String)
  deriving Repr

structure Rule where
  conditions : List Condition
  action : Action
  deriving Repr

def Rule.matches (r : Rule) (p : Packet) : Bool := r.conditions.all (Condition.matches p)

inductive Hook where
  | prerouting | input | forward | output | postrouting
  deriving DecidableEq, Repr

inductive ChainType where
  | filter | nat
  deriving DecidableEq, Repr

structure Chain where
  name : String
  hook : Hook
  kind : ChainType
  priority : Int
  policy : Verdict
  rules : List Rule
  deriving Repr

inductive Family where
  | ip | ip6 | inet
  deriving DecidableEq, Repr

structure Helper where
  name : String
  kind : String
  deriving Repr

structure Table where
  family : Family
  name : String
  helpers : List Helper := []
  chains : List Chain
  deriving Repr

abbrev Ruleset := List Table

/-- NAT allocation and reverse conntrack translations are outside this model.
    This records the selected translation, not a fictional deterministic allocator. -/
inductive NatDecision where
  | unchanged
  | source (addr : BitVec 32) (ports : Option PortMatch)
  | destination (addr : BitVec 32) (port : Option (BitVec 16))
  | masquerade
  deriving DecidableEq, Repr

def Action.terminal : Action → Bool
  | .mark _ | .mss _ | .helper _ => false
  | _ => true

/-- Projection onto verdicts: supported effects cannot change any match field. -/
def evalFilter (policy : Verdict) : List Rule → Packet → Verdict
  | [], _ => policy
  | r :: rs, p =>
    match r.action with
    | .accept => if r.matches p then .accept else evalFilter policy rs p
    | .drop => if r.matches p then .drop else evalFilter policy rs p
    | .snat .. | .dnat .. | .masquerade =>
        if r.matches p then .accept else evalFilter policy rs p
    | _ => evalFilter policy rs p

def Chain.eval (c : Chain) (p : Packet) : Verdict := evalFilter c.policy c.rules p

def evalNat : List Rule → Packet → NatDecision
  | [], _ => .unchanged
  | r :: rs, p =>
      if r.matches p then
        match r.action with
        | .snat addr ports => .source addr ports
        | .dnat addr port => .destination addr port
        | .masquerade => .masquerade
        | .accept | .drop => .unchanged
        | _ => evalNat rs p
      else evalNat rs p

structure Effects where
  mark : BitVec 32 := 0
  mss : Option (BitVec 16) := none
  /-- Requested helper; actual attachment depends on conntrack hook timing. -/
  helperRequest : Option String := none
  deriving Repr

/-- Applied effects up to the first terminal rule; absent MSS is not synthesized. -/
def evalEffects : List Rule → Packet → Effects → Effects
  | [], _, e => e
  | r :: rs, p, e =>
    if r.matches p then
      match r.action with
      | .mark n => evalEffects rs p {e with mark := n}
      | .mss n => evalEffects rs p {e with mss := e.mss.map (fun old => if old.toNat ≤ n.toNat then old else n)}
      | .helper n => evalEffects rs p {e with helperRequest := some n}
      | _ => e
    else evalEffects rs p e

structure Verified (P : Ruleset → Prop) where
  ruleset : Ruleset
  proof : P ruleset

end Router
