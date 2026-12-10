import Nftproof.Model.Eval
import Std.Tactic.BVDecide
open Nftproof

example (a : BitVec 32) :
    (Cidr.mk 0 ⟨0, by decide⟩).contains a = true := by
  simp [Cidr.contains, Cidr.network, Cidr.mask]
example (a b : BitVec 32) :
    (Cidr.mk a ⟨32, by decide⟩).contains b = (a == b) := by
  simp [Cidr.contains, Cidr.network, Cidr.mask]
  bv_decide
example (a : BitVec 32) :
    (Cidr.mk 0xC6336400 ⟨24, by decide⟩).contains a =
      decide ((0xC6336400 : BitVec 32) ≤ a ∧ a ≤ (0xC63364FF : BitVec 32)) := by
  simp [Cidr.contains, Cidr.network, Cidr.mask]
  bv_decide
