import Nftproof.Model.Eval
namespace Nftproof
theorem eval_nil (v : Verdict) (p : Packet) : evalRules v [] p = v := rfl
theorem eval_first (v : Verdict) (r : Rule) (rs : List Rule) (p : Packet)
    (h : r.applies p = true) : evalRules v (r :: rs) p = r.verdict := by
  simp [evalRules, h]
theorem eval_skip (v : Verdict) (r : Rule) (rs : List Rule) (p : Packet)
    (h : r.applies p = false) : evalRules v (r :: rs) p = evalRules v rs p := by
  simp [evalRules, h]
end Nftproof
