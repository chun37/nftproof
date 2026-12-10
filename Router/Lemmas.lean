import Router.Model
namespace Router
/-- Linux's MSS setter clamps down; it must not increase an already smaller MSS. -/
theorem mssClamp_noIncrease (old cap : BitVec 16) :
    (if old.toNat ≤ cap.toNat then old else cap).toNat ≤ old.toNat := by
  split <;> simp_all <;> omega
end Router
