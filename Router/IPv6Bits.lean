import Router.Model
import Std.Tactic.BVDecide
open Router
example (a : BitVec 128) :
    (Cidr6.mk 0 ⟨0, by decide⟩).contains a = true := by
  simp [Cidr6.contains, Cidr6.network]
example (a b : BitVec 128) :
    (Cidr6.mk a ⟨128, by decide⟩).contains b = (a == b) := by
  simp [Cidr6.contains, Cidr6.network]
  bv_decide
example (a : BitVec 128) :
    (Cidr6.mk 0x20010DB8000000000000000000000000 ⟨64, by decide⟩).contains a =
      ((a >>> 64) == (0x20010DB800000000 : BitVec 128)) := by
  simp [Cidr6.contains, Cidr6.network]
  bv_decide
