import Examples.Router.Proofs
open Router
private def check (name : String) (b : Bool) : IO Unit :=
  unless b do throw (IO.userError s!"FAIL: {name}")
def main : IO Unit := do
  let rs := Examples.Router.ruleset
  let p : Packet := {
    iif := "lan0", oif := "map0", src4 := 0xC0000202, dst4 := 0xCB0071C8
    l4proto := 17, nextHeader := 17, sport := 20000, dport := 53
  }
  check "bounded UDP source translation" (natEval rs "example_nat" "postrouting" p == .source 0xCB007114 (some (.range 40000 40127)))
  check "bounded TCP source translation" (natEval rs "example_nat" "postrouting" {p with l4proto := 6} == .source 0xCB007114 (some (.range 40000 40127)))
  check "IPv6 table boundary" (natEval rs "example_nat" "postrouting" {p with family := .v6, oif := "fixed0"} == .unchanged)
  check "fixed source port" (natEval rs "example_nat" "postrouting" {p with oif := "fixed0", src4 := 0xCB00710B, sport := 51820} == .unchanged)
  check "WAN masquerade" (natEval rs "example_nat" "postrouting" {p with oif := "wan0"} == .masquerade)
  let incoming := {p with iif := "wan0", dst4 := 0xCB00710A, l4proto := 6, dport := 443}
  check "HTTPS destination translation" (natEval rs "example_nat" "prerouting" incoming == .destination 0xC633640A (some 443))
  check "no alternate HTTPS target" (natEval rs "example_nat" "prerouting" {incoming with dst4 := 0xCB00710C} == .unchanged)
  check "SSH is not forwarded" (natEval rs "example_nat" "prerouting" {incoming with dport := 22} == .unchanged)
  let rules := (Examples.Router.forward rs).rules
  let syn := {p with l4proto := 6, flags := 2}
  check "MSS input side" ((evalEffects rules syn {mss := some 1460}).mss == some 1306)
  check "MSS output side" ((evalEffects rules {syn with iif := "wan0", oif := "mgmt0"} {mss := some 1460}).mss == some 1306)
  check "MSS nontrunk" ((evalEffects rules {syn with iif := "vpn0"} {mss := some 1460}).mss == some 1420)
  check "smaller MSS not increased" ((evalEffects rules syn {mss := some 1200}).mss == some 1200)
  check "no MSS synthesized" ((evalEffects rules syn {}).mss == none)
  check "RST is not SYN" ((evalEffects rules {syn with flags := 4} {mss := some 1460}).mss == some 1460)
  check "established guest isolation" ((Examples.Router.forward rs).eval {p with iif := "guest0", oif := "mgmt0", ct := .established} == .drop)
  check "extension-header distinction" (!(Condition.next .v6 [58]).matches {p with family := .v6, nextHeader := 0, l4proto := 58})
  IO.println "PASS: 16 synthetic router model/effect checks"
