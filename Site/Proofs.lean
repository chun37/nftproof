import Site.Policy
import Site.Ruleset
namespace Site
open Nftproof
theorem noMgmt : NoMgmtFromWan ruleset := by
  intro p hi hp hc
  simp [ruleset, Chain.eval, evalRules, Rule.applies, optionalMatch,
    PortMatch.contains, hi, hp, hc]
theorem lanDns : LanDnsAllowed ruleset := by
  intro p hi hproto hp
  cases hct : p.ct <;>
    simp [ruleset, Chain.eval, evalRules, Rule.applies, optionalMatch,
      PortMatch.contains, hi, hproto, hp, hct]
theorem established : EstablishedAllowed ruleset := by
  intro p hc
  simp [ruleset, Chain.eval, evalRules, Rule.applies, optionalMatch, hc]
theorem guestIsolation : GuestIsolation ruleset := by
  intro p hi ho
  simp [ruleset, Chain.eval, evalRules, Rule.applies, optionalMatch, hi, ho]
theorem lanInternet : LanInternetAllowed ruleset := by
  intro p hi ho
  cases hct : p.ct <;>
    simp [ruleset, Chain.eval, evalRules, Rule.applies, optionalMatch, hi, ho, hct]
theorem satisfiesPolicy : Policy ruleset :=
  ⟨noMgmt, lanDns, established, guestIsolation, lanInternet⟩
def verified : VerifiedRuleset Policy := ⟨ruleset, satisfiesPolicy⟩
end Site
