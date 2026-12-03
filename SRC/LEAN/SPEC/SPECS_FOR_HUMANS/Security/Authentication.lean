import L2TPD.Core
/-! The PPP authentication gate. Proved in `L2TPDProofs.Core`. -/
namespace L2TPD

/-! ## The phase rules (definition used only to state the spec) -/

/-- The phase reached from `p` after the events `evs`, using the server's own
    phase rules `Phase.next`. -/
def runPhase (p : Phase) (evs : List PEvent) : Phase := evs.foldl Phase.next p

/-! ## Authentication gate -/

/-- PRIMARY SPEC In the PPP phase rules the server uses to move a session between phases, a session that is not already in the network phase (where IP traffic is forwarded) can only get there through a successful-authentication event. -/
def network_needs_auth_spec : Prop :=
  ∀ (evs : List PEvent) (p : Phase),
    p ≠ .network → runPhase p evs = .network → PEvent.authOk ∈ evs

end L2TPD
