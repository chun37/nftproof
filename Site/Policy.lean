import Nftproof.Model.Eval
namespace Site
open Nftproof
def NoMgmtFromWan (rs : Ruleset) : Prop :=
  ∀ p : Packet, p.iif = .wan → p.dport = some 22 → p.ct = .new →
    rs.input.eval p = .drop
def LanDnsAllowed (rs : Ruleset) : Prop :=
  ∀ p : Packet, p.iif = .lan → p.proto = .udp → p.dport = some 53 →
    rs.input.eval p = .accept
def EstablishedAllowed (rs : Ruleset) : Prop :=
  ∀ p : Packet, p.ct = .established → rs.input.eval p = .accept
def GuestIsolation (rs : Ruleset) : Prop :=
  ∀ p : Packet, p.iif = .guest → p.oif = some .mgmt →
    rs.forward.eval p = .drop
def LanInternetAllowed (rs : Ruleset) : Prop :=
  ∀ p : Packet, p.iif = .lan → p.oif = some .wan →
    rs.forward.eval p = .accept
def Policy (rs : Ruleset) : Prop :=
  NoMgmtFromWan rs ∧ LanDnsAllowed rs ∧ EstablishedAllowed rs ∧
  GuestIsolation rs ∧ LanInternetAllowed rs
end Site
