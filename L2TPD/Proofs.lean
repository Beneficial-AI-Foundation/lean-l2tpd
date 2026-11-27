/-!
  Verified core pieces that the server uses directly:
  * L2TP control-channel sequencing (RFC 2661 §5.8),
  * the client IP pool,
  * the PPP phase machine (authentication gate).
-/
namespace L2TPD

/-! ## L2TP control-channel sequencing -/

def seqMod : Nat := 65536
def nextSeq (n : Nat) : Nat := (n + 1) % seqMod

/-- A control message is processed only if its Ns is exactly the next expected. -/
def acceptCtl (nr ns : Nat) : Bool := ns == nr

/-- The Ns values the receiver actually processes, given any incoming stream. -/
def delivered : Nat → List Nat → List Nat
  | _, [] => []
  | nr, ns :: rest =>
    if acceptCtl nr ns then ns :: delivered (nextSeq nr) rest else delivered nr rest

/-- **In-order, gap-free, exactly-once.** Whatever an attacker or a lossy
    network sends, the processed control messages are numbered
    nr, nr+1, nr+2, … (mod 2¹⁶): no reordering, no gaps, no duplicates. -/
theorem delivered_consecutive : ∀ (l : List Nat) (nr : Nat), nr < seqMod →
    delivered nr l = (List.range (delivered nr l).length).map (fun i => (nr + i) % seqMod)
  | [], _, _ => rfl
  | ns :: rest, nr, h => by
    unfold delivered
    by_cases ha : acceptCtl nr ns = true
    · simp only [ha, if_true, List.length_cons]
      have hn : ns = nr := by simpa [acceptCtl] using ha
      have h2 : nextSeq nr < seqMod := Nat.mod_lt _ (by decide)
      rw [List.range_succ_eq_map, List.map_cons, List.map_map]
      have ih := delivered_consecutive rest (nextSeq nr) h2
      conv => lhs; rw [ih]
      congr 1
      · simp [hn, Nat.mod_eq_of_lt h]
      · apply List.map_congr_left
        intro i _
        simp only [Function.comp, nextSeq, seqMod] at *
        omega
    · simp only [ha]
      exact delivered_consecutive rest nr h

/-! ## Client IP pool -/

def poolAlloc (start size : Nat) (used : List Nat) : Option Nat :=
  ((List.range size).map (start + ·)).find? (fun ip => !used.contains ip)

/-- An allocated address is in the pool and not in use by anyone else. -/
theorem poolAlloc_fresh {start size used ip} (h : poolAlloc start size used = some ip) :
    ip ∉ used ∧ start ≤ ip ∧ ip < start + size := by
  unfold poolAlloc at h
  have hp := List.find?_some h
  have hm := List.mem_of_find?_eq_some h
  simp only [List.mem_map, List.mem_range] at hm
  obtain ⟨i, hi, rfl⟩ := hm
  refine ⟨?_, by omega, by omega⟩
  intro hu
  simp at hp
  exact hp hu

/-- No two clients ever get the same IP. -/
theorem poolAlloc_nodup {start size used ip} (hn : used.Nodup)
    (h : poolAlloc start size used = some ip) : (ip :: used).Nodup :=
  List.nodup_cons.2 ⟨(poolAlloc_fresh h).1, hn⟩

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

def runPhase (p : Phase) (evs : List PEvent) : Phase := evs.foldl Phase.next p

/-- **Authentication gate.** Starting from link establishment, the only way to
    reach the network phase (where IP packets are forwarded) is through an
    `authOk` event, which the server raises only after MS-CHAPv2 verification. -/
theorem network_needs_auth : ∀ (evs : List PEvent) (p : Phase),
    p ≠ .network → runPhase p evs = .network → PEvent.authOk ∈ evs
  | [], p, hp, h => absurd h hp
  | e :: rest, p, hp, h => by
    simp only [runPhase, List.foldl_cons] at h
    by_cases he : e = .authOk
    · subst he; exact List.mem_cons_self _ _
    · apply List.mem_cons_of_mem
      apply network_needs_auth rest (p.next e) _ h
      cases p <;> cases e <;> simp_all [Phase.next]

end L2TPD
