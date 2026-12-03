import L2TPD.Core
/-! Ordering of L2TP control messages. Proved in `L2TPDProofs.Core`. -/
namespace L2TPD

/-! ## Model of the receiver (definition used only to state the spec) -/

/-- The Ns values the receiver actually processes, given any incoming stream. -/
def delivered : Nat → List Nat → List Nat
  | _, [] => []
  | nr, ns :: rest =>
    if acceptCtl nr ns then ns :: delivered (nextSeq nr) rest else delivered nr rest

/-! ## In-order, gap-free, exactly-once -/

/-- PRIMARY SPEC In the model of the L2TP control channel built from the server's acceptance check, whatever sequence numbers arrive, the messages accepted are numbered consecutively from the expected number (wrapping at 65536), with no gaps, repeats or reordering, provided the expected number starts below 65536. -/
def delivered_consecutive_spec : Prop :=
  ∀ (l : List Nat) (nr : Nat), nr < seqMod →
    delivered nr l = (List.range (delivered nr l).length).map (fun i => (nr + i) % seqMod)

end L2TPD
