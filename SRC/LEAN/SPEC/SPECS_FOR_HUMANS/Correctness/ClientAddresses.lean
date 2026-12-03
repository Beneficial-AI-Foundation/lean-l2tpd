import L2TPD.Core
/-! Addresses handed to clients from the pool. Proved in `L2TPDProofs.Core`. -/
namespace L2TPD

/-! ## Pool allocation -/

/-- PRIMARY SPEC When the address pool hands out an address, that address is inside the configured pool range and is not in the list of in-use addresses it was given. -/
def poolAlloc_fresh_spec : Prop :=
  ∀ {start size : Nat} {used : List Nat} {ip : Nat},
    poolAlloc start size used = some ip → ip ∉ used ∧ start ≤ ip ∧ ip < start + size

end L2TPD
