/-!
  Core pieces that the server uses directly, and that the specs talk about:
  * L2TP control-channel sequencing (RFC 2661 §5.8),
  * the client IP pool,
  * the PPP phase machine (authentication gate).
  The statements about them are in `SRC/LEAN/SPEC/SPECS_FOR_HUMANS`, the
  proofs in `SRC/LEAN/PROOF/L2TPDProofs/Core.lean`.
-/
namespace L2TPD

/-! ## L2TP control-channel sequencing -/

def seqMod : Nat := 65536
def nextSeq (n : Nat) : Nat := (n + 1) % seqMod

/-- A control message is processed only if its Ns is exactly the next expected. -/
def acceptCtl (nr ns : Nat) : Bool := ns == nr

/-! ## Client IP pool -/

def poolAlloc (start size : Nat) (used : List Nat) : Option Nat :=
  ((List.range size).map (start + ·)).find? (fun ip => !used.contains ip)

/-! ## PPP phase machine (RFC 1661 §3.2) -/

inductive Phase | establish | authenticate | network | terminate | dead
  deriving DecidableEq, Repr, Inhabited

inductive PEvent | lcpOpened | authOk | authFail | down
  deriving DecidableEq, Repr

def Phase.next : Phase → PEvent → Phase
  | _, .down => .dead
  | .establish, .lcpOpened => .authenticate
  | .authenticate, .authOk => .network
  | .authenticate, .authFail => .terminate
  | p, _ => p

end L2TPD
