import Nftproof.Model.Eval
namespace Site
open Nftproof
def ruleset : Ruleset := {
  input := {
    rules := [
      { ct := some [.established, .related], verdict := .accept },
      { iif := some .lan, proto := some .udp, dport := some (.single 53), verdict := .accept },
      { iif := some .lan, proto := some .tcp, dport := some (.single 53), verdict := .accept },
      { iif := some .mgmt, proto := some .tcp, dport := some (.range 22 22),
        saddr := some { addr := 0xC6336400, len := 24 }, verdict := .accept }
    ] }
  forward := {
    rules := [
      -- Isolation applies even to established and related packets.
      { iif := some .guest, oif := some .mgmt, verdict := .drop },
      { ct := some [.established, .related], verdict := .accept },
      { iif := some .lan, oif := some .wan, verdict := .accept },
      { iif := some .guest, oif := some .wan, verdict := .accept }
    ] }
}
end Site
