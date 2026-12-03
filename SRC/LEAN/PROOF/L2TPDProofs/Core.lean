import SPECS_FOR_HUMANS.Correctness.ControlChannelSequencing
import SPECS_FOR_HUMANS.Correctness.ClientAddresses
import SPECS_FOR_HUMANS.Security.Authentication
/-!
  Proofs of the specs about the core pieces in `L2TPD.Core`: control-channel
  sequencing, the client IP pool and the PPP authentication gate. Proof text
  is unchanged from the earlier `L2TPD/Proofs.lean`.
-/
namespace L2TPD

/-! ## L2TP control-channel sequencing -/

/-- **In-order, gap-free, exactly-once.** Whatever an attacker or a lossy
    network sends, the processed control messages are numbered
    nr, nr+1, nr+2, … (mod 2¹⁶): no reordering, no gaps, no duplicates. -/
theorem delivered_consecutive : delivered_consecutive_spec := fun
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

/-- An allocated address is in the pool and not in use by anyone else. -/
theorem poolAlloc_fresh : poolAlloc_fresh_spec := by
  intro start size used ip h
  unfold poolAlloc at h
  have hp := List.find?_some h
  have hm := List.mem_of_find?_eq_some h
  simp only [List.mem_map, List.mem_range] at hm
  obtain ⟨i, hi, rfl⟩ := hm
  refine ⟨?_, by omega, by omega⟩
  intro hu
  simp at hp
  exact hp hu

/-- No two clients ever get the same IP. A corollary of `poolAlloc_fresh`,
    kept as a lemma: a reader could not tell it apart from that spec. -/
theorem poolAlloc_nodup {start size used ip} (hn : used.Nodup)
    (h : poolAlloc start size used = some ip) : (ip :: used).Nodup :=
  List.nodup_cons.2 ⟨(poolAlloc_fresh h).1, hn⟩

/-! ## PPP phase machine (RFC 1661 §3.2) -/

/-- **Authentication gate.** Starting from link establishment, the only way to
    reach the network phase (where IP packets are forwarded) is through an
    `authOk` event, which the server raises only after MS-CHAPv2 verification. -/
theorem network_needs_auth : network_needs_auth_spec := fun
  | [], p, hp, h => absurd h hp
  | e :: rest, p, hp, h => by
    simp only [runPhase, List.foldl_cons] at h
    by_cases he : e = .authOk
    · subst he; exact List.mem_cons_self _ _
    · apply List.mem_cons_of_mem
      apply network_needs_auth rest (p.next e) _ h
      cases p <;> cases e <;> simp_all [Phase.next]

end L2TPD
