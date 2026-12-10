import Site.Proofs
import Nftproof.Codegen.Nft
import Test.Bits
open Nftproof Nftproof.Codegen

private def Except.isError : Except ε α → Bool
  | .error _ => true
  | .ok _ => false

private def check (name : String) (b : Bool) : IO Unit :=
  unless b do throw (IO.userError s!"FAIL: {name}")

def main : IO Unit := do
  let cfg : Ifaces := ⟨"wan0", "lan0", "guest0", "mgmt0"⟩
  let p : Packet := { iif := .wan, proto := .tcp, dport := some 22 }
  check "WAN SSH" (Site.ruleset.input.eval p == .drop)
  check "first match" (evalRules .drop [{verdict := .accept}, {verdict := .drop}] p == .accept)
  check "empty chain policy" (evalRules .accept [] p == .accept)
  check "unknown interface" (Site.ruleset.input.eval {p with iif := .other} == .drop)
  check "unknown protocol" (Site.ruleset.input.eval {p with proto := .other} == .drop)
  check "untracked" (Site.ruleset.input.eval {p with ct := .untracked} == .drop)
  check "missing transport" (!(Rule.applies {dport := some (.single 22), verdict := .accept} {p with dport := none}))
  check "icmp has no port match" (!(Rule.applies {dport := some (.single 22), verdict := .accept} {p with proto := .icmp}))
  check "CIDR lower" ((Cidr.mk 0xC633647B ⟨24, by decide⟩).contains 0xC6336400)
  check "CIDR upper" ((Cidr.mk 0xC6336400 ⟨24, by decide⟩).contains 0xC63364FF)
  check "CIDR outside" (!(Cidr.mk 0xC6336400 ⟨24, by decide⟩).contains 0xCB007100)
  check "range lower" ((PortMatch.range 10 20).contains 10)
  check "range upper" ((PortMatch.range 10 20).contains 20)
  check "range outside" (!(PortMatch.range 10 20).contains 21)
  check "guest established isolation" (Site.ruleset.forward.eval
    {p with iif := .guest, oif := some .mgmt, ct := .established} == .drop)
  check "mapping aliases rejected" ((renderVerified {cfg with lan := "wan0"} Site.verified).isError)
  check "name injection rejected" ((renderVerified {cfg with wan := "x\" accept"} Site.verified).isError)
  check "long name rejected" ((renderVerified {cfg with wan := "abcdefghijklmnop"} Site.verified).isError)
  let raw (r : Rule) : VerifiedRuleset (fun _ => True) :=
    ⟨{input := {rules := [r]}, forward := {}}, trivial⟩
  check "reversed range rejected" ((renderVerified cfg (raw {dport := some (.range 20 10), verdict := .accept})).isError)
  check "input oif rejected" ((renderVerified cfg (raw {oif := some .wan, verdict := .accept})).isError)
  check "empty state rejected" ((renderVerified cfg (raw {ct := some [], verdict := .accept})).isError)
  check "nontransport port rejected" ((renderVerified cfg (raw {proto := some .icmp, dport := some (.single 22), verdict := .accept})).isError)
  check "other interface rejected" ((renderVerified cfg (raw {iif := some .other, verdict := .accept})).isError)
  check "other protocol rejected" ((renderVerified cfg (raw {proto := some .other, verdict := .accept})).isError)
  IO.println "PASS: 24 model/codegen checks + kernel-checked BitVec lemmas"
