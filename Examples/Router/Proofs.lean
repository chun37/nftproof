import Examples.Router.Policy
import Examples.Router.Ruleset
namespace Examples.Router
open _root_.Router
open Nftproof (Cidr)
set_option maxRecDepth 8192
theorem establishedInput : EstablishedInput ruleset := by
  intro p hc
  simp [input, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches, Condition.matches, hc]
theorem invalidInput : InvalidInput ruleset := by
  intro p hc
  simp [input, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches, Condition.matches, hc]
theorem guestNoSsh : GuestNoSsh ruleset := by
  intro p hi hc hl hn hd
  simp [input, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, portContains, hi, hc, hl, hn, hd]
theorem guestIsolation : GuestIsolation ruleset := by
  intro p hi ho
  simp [forward, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, hi, ho]
theorem lanDns : LanDns ruleset := by
  intro p hi hc hl ht hd
  simp [input, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, portContains, hi, hc, hl, ht, hd]
theorem lanInternet : LanInternet ruleset := by
  intro p hi ho hc
  simp [forward, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, hi, ho, hc]
theorem icmp6 : Icmp6 ruleset := by
  intro p hf hn hc
  simp [input, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, hf, hn, hc]
theorem outputDns : OutputDns ruleset := by
  intro p ho hc hl ht hd
  simp [output, findChain, ruleset, inputChain, forwardChain, outputChain, Chain.eval, evalFilter, Rule.matches,
    Condition.matches, portContains, ho, hc, hl, ht, hd]
theorem publicHttps : PublicHttps ruleset := by
  intro p hf hi ha hl ht hd
  simp [natEval, findChain, ruleset, evalNat, Rule.matches, Condition.matches,
    Cidr.contains, Cidr.network, Cidr.mask, portContains, hf, hi, ha, hl, ht, hd]
theorem satisfies : Policy ruleset :=
  ⟨establishedInput, invalidInput, guestNoSsh, guestIsolation, lanDns, lanInternet, icmp6, outputDns, publicHttps⟩
def verified : Verified Policy := ⟨ruleset, satisfies⟩
end Examples.Router
