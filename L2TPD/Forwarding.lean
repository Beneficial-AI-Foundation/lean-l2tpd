import L2TPD.Server
/-!
# End-to-end forwarding guarantee

Proved about the real server function `handle`, not a model of it.
-/
namespace L2TPD

/-- Packet `d` is justified by server state `S`: some session of `S` is up,
    has finished IP configuration (so it is in the network phase), and was
    assigned exactly the source address `d` carries. -/
def TunOk (S : Server) (d : ByteArray) : Prop :=
  ∃ t ∈ S.tunnels, ∃ s ∈ t.sessions,
    s.up = true ∧ s.ppp.ipUp = true ∧ s.ppp.clientIp = some (d.u32 12)

/-- Every TUN packet emitted so far is justified by `S`. -/
def Inv (S : Server) (w : World) : Prop := ∀ d, Out.tun d ∈ w.outs.toList → TunOk S d

/-- Action `x` keeps `Inv S`. -/
def Pres (S : Server) (x : M α) : Prop := ∀ w, Inv S w → Inv S (x w).2

theorem pres_pure (a : α) : Pres S (pure a : M α) := fun _ h => h

theorem pres_bind {x : M α} {f : α → M β} (hx : Pres S x) (hf : ∀ a, Pres S (f a)) :
    Pres S (x >>= f) := fun w h => hf _ _ (hx w h)

theorem pres_get : Pres S (get : M World) := fun _ h => h

theorem pres_set (w' : World) (h' : Inv S w') : Pres S (set w' : M Unit) := fun _ _ => h'

theorem pres_modifyGet {f : World → α × World} (hf : ∀ w, Inv S w → Inv S (f w).2) :
    Pres S (modifyGet f : M α) := fun w h => hf w h

theorem pres_modify {f : World → World} (hf : ∀ w, Inv S w → Inv S (f w)) :
    Pres S (modify f : M Unit) := fun w h => hf w h

theorem inv_push {w : World} (h : Inv S w) (o : Out) (ho : ∀ d, o = .tun d → TunOk S d) :
    Inv S { w with outs := w.outs.push o } := by
  intro d hd
  simp only [Array.push_toList, List.mem_append, List.mem_singleton] at hd
  rcases hd with hd | hd
  · exact h d hd
  · exact ho d hd.symm

theorem pres_emit (o : Out) (ho : ∀ d, o = .tun d → TunOk S d) : Pres S (emit o) :=
  fun _ h => inv_push h o ho

theorem pres_forIn {β σ : Type} (l : List β) (init : σ) (f : β → σ → M (ForInStep σ))
    (hf : ∀ b c, Pres S (f b c)) : Pres S (forIn l init f) := by
  induction l generalizing init with
  | nil => exact pres_pure _
  | cons b bs ih =>
    rw [List.forIn_cons]
    apply pres_bind (hf b init)
    intro r; cases r
    · exact pres_pure _
    · exact ih _

theorem pres_get_bind {f : World → M β} (hf : ∀ w, Inv S w → Pres S (f w)) :
    Pres S (get >>= f) := fun w h => hf w h w h

theorem pres_set_same (w' : World) (hw : ∀ w, Inv S w → Inv S w') : Pres S (set w' : M Unit) :=
  fun w h => hw w h

/-- `Inv` only looks at the outputs, so changing anything else keeps it. -/
theorem inv_srv (h : Inv S w) : Inv S { w with srv := x } := h
theorem inv_rpos (h : Inv S w) : Inv S { w with rpos := x } := h

theorem pres_emit_udp (a : Addr) (d : ByteArray) : Pres S (emit (.udp a d)) :=
  pres_emit _ (fun _ h => by cases h)
theorem pres_logm (m : String) : Pres S (logm m) := pres_emit _ (fun _ h => by cases h)

theorem pres_nowMs : Pres S nowMs := fun _ h => h
theorem pres_cfg : Pres S cfg := fun _ h => h
theorem pres_getTunnel (tid : Nat) : Pres S (getTunnel tid) := fun _ h => h
theorem pres_putTunnel (t : Tunnel) : Pres S (putTunnel t) := fun _ h => h
theorem pres_dropTunnel (tid : Nat) : Pres S (dropTunnel tid) := fun _ h => h
theorem pres_rnd (n : Nat) : Pres S (rnd n) := fun _ h => h

attribute [irreducible] Pres

/-- Building blocks known to keep `Inv`; extended with `macro_rules` below. -/
syntax "pres_lib" : tactic
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_pure _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_get)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_nowMs)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_cfg)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_getTunnel _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_putTunnel _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_dropTunnel _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_rnd _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_logm _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_emit_udp _ _)
macro_rules | `(tactic| pres_lib) => `(tactic| (with_reducible apply pres_modify) <;> exact fun _ h => h)
macro_rules | `(tactic| pres_lib) => `(tactic| (with_reducible apply pres_set_same) <;> exact fun _ h => h)
macro_rules | `(tactic| pres_lib) => `(tactic| (with_reducible apply pres_set) <;> assumption)

/-- Mechanical proof search for actions that never write to TUN. -/
syntax "pres_auto" : tactic
macro_rules
  | `(tactic| pres_auto) => `(tactic| repeat' (first
      | pres_lib
      | assumption
      | (dsimp only; done)
      | with_reducible apply pres_get_bind
      | with_reducible apply pres_bind
      | with_reducible apply pres_forIn
      | split
      | intro _
      | dsimp only))

theorem pres_sendPpp (t : Tunnel) (s : Session) (p : Nat) (d : ByteArray) :
    Pres S (sendPpp t s p d) := by unfold sendPpp; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendPpp _ _ _ _)
theorem pres_sendZlb (t : Tunnel) : Pres S (sendZlb t) := by unfold sendZlb; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendZlb _)
theorem pres_sendCtl (t : Tunnel) (sid : Nat) (b : ByteArray) : Pres S (sendCtl t sid b) := by
  unfold sendCtl; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendCtl _ _ _)
theorem pres_sendLcpReq (t : Tunnel) (s : Session) : Pres S (sendLcpReq t s) := by
  unfold sendLcpReq; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendLcpReq _ _)
theorem pres_sendChallenge (t : Tunnel) (s : Session) : Pres S (sendChallenge t s) := by
  unfold sendChallenge; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendChallenge _ _)
theorem pres_sendIpcpReq (t : Tunnel) (s : Session) : Pres S (sendIpcpReq t s) := by
  unfold sendIpcpReq; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_sendIpcpReq _ _)


theorem pres_terminate (t : Tunnel) (s : Session) (w : String) : Pres S (terminate t s w) := by
  unfold terminate; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_terminate _ _ _)
theorem pres_advance (t : Tunnel) (s : Session) : Pres S (advance t s) := by
  unfold advance; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_advance _ _)
theorem pres_usedIps : Pres S usedIps := by unfold usedIps; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_usedIps)
theorem pres_handleLcp (t : Tunnel) (s : Session) (p : ByteArray) : Pres S (handleLcp t s p) := by
  unfold handleLcp; pres_auto
theorem pres_handleChap (t : Tunnel) (s : Session) (p : ByteArray) : Pres S (handleChap t s p) := by
  unfold handleChap; pres_auto
theorem pres_handleIpcp (t : Tunnel) (s : Session) (p : ByteArray) : Pres S (handleIpcp t s p) := by
  unfold handleIpcp; pres_auto

macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_handleLcp _ _ _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_handleChap _ _ _)
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_handleIpcp _ _ _)

theorem pres_closeSession (t : Tunnel) (s : Session) (n : Bool) : Pres S (closeSession t s n) := by
  unfold closeSession; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_closeSession _ _ _)
theorem pres_processCtl (t : Tunnel) (sid : Nat) (a : List (Nat × Nat × ByteArray)) :
    Pres S (processCtl t sid a) := by
  unfold processCtl; pres_auto
macro_rules | `(tactic| pres_lib) => `(tactic| with_reducible exact pres_processCtl _ _ _)
theorem pres_handleControl (peer : Addr) (pkt : ByteArray) : Pres S (handleControl peer pkt) := by
  unfold handleControl; pres_auto
theorem pres_handleTun (pkt : ByteArray) : Pres S (handleTun pkt) := by
  unfold handleTun; pres_auto
theorem pres_tick : Pres S tick := by
  unfold tick; pres_auto

/-- The only place that writes to TUN: a session from `S` passes the check. -/
theorem pres_handlePpp (t : Tunnel) (s : Session) (f : ByteArray)
    (ht : t ∈ S.tunnels) (hs : s ∈ t.sessions) (hup : s.up = true) :
    Pres S (handlePpp t s f) := by
  unfold handlePpp; pres_auto
  all_goals
    rename_i hc
    apply pres_emit
    intro d hd
    cases hd
    simp only [Bool.and_eq_true, beq_iff_eq] at hc
    exact ⟨t, ht, s, hs, hup, hc.1.1.1, hc.2.symm⟩

/-- Like `Pres`, but also knowing the server state is still exactly `S`. -/
def PresS (S : Server) (x : M α) : Prop := ∀ w, Inv S w → w.srv = S → Inv S (x w).2

theorem presS_of_pres {x : M α} (h : Pres S x) : PresS S x := by
  unfold Pres at h; exact fun w hw _ => h w hw

theorem presS_getTunnel_bind {f : Option Tunnel → M β}
    (hf : ∀ o, S.tunnels.find? (·.localTid == tid) = o → PresS S (f o)) :
    PresS S (getTunnel tid >>= f) := by
  intro w hw hs
  have := hf _ (by rw [← hs]) w hw hs
  exact this

theorem presS_pure (a : α) : PresS S (pure a : M α) := fun _ h _ => h

theorem presS_pure_bind {f : α → M β} (a : α) (h : PresS S (f a)) : PresS S (pure a >>= f) := h

theorem presS_ite {c : Prop} [Decidable c] {a b : M α} (ha : c → PresS S a) (hb : ¬c → PresS S b) :
    PresS S (if c then a else b) := by
  by_cases h : c
  · rw [if_pos h]; exact ha h
  · rw [if_neg h]; exact hb h

attribute [irreducible] PresS

theorem presS_data (peer : Addr) (pkt : ByteArray) : PresS S (handleData peer pkt) := by
  unfold handleData
  dsimp only
  repeat' (first
    | with_reducible exact presS_pure _
    | with_reducible apply presS_pure_bind
    | (with_reducible apply presS_ite) <;> intro _
    | (with_reducible apply presS_getTunnel_bind) <;> intro o ho)
  all_goals
    rcases o with _ | t
    · exact presS_pure _
    dsimp only
    have ht : t ∈ S.tunnels := List.mem_of_find?_eq_some ho
    apply presS_ite (fun _ => presS_pure _)
    intro _
    apply presS_pure_bind
    split
    · rename_i s hfs
      have hs : s ∈ t.sessions := List.mem_of_find?_eq_some hfs
      apply presS_ite (fun _ => presS_pure _)
      intro hu
      have hup : s.up = true := by simpa using hu
      apply presS_pure_bind
      apply presS_of_pres
      apply pres_bind (pres_handlePpp _ _ _ ht hs hup)
      pres_auto
    · exact presS_pure _

theorem presS_udp (peer : Addr) (pkt : ByteArray) : PresS S (handleUdp peer pkt) := by
  unfold handleUdp
  repeat' (first
    | with_reducible exact presS_pure _
    | with_reducible exact presS_data _ _
    | with_reducible exact presS_of_pres (pres_handleControl _ _)
    | with_reducible apply presS_pure_bind
    | (with_reducible apply presS_ite) <;> intro _
    | dsimp only)

/-- **Forwarding gate, proved on the real server.** Whatever the current state
    and whatever input arrives (a UDP datagram, a packet from TUN, or a timer
    tick), every IP packet the server writes to TUN comes from a session that
    is up, has completed sign-in and IP configuration (network phase), and
    carries as its source address exactly the IP that session was assigned. -/
theorem handle_tun_justified (srv : Server) (now : Nat) (rand : ByteArray) (i : Input)
    (d : ByteArray) (h : Out.tun d ∈ (handle srv now rand i).2.toList) :
    ∃ t ∈ srv.tunnels, ∃ s ∈ t.sessions,
      s.up = true ∧ s.ppp.phase = .network ∧ s.ppp.ipUp = true ∧
      s.ppp.clientIp = some (d.u32 12) := by
  have h0 : Inv srv ({ srv, now, rand } : World) := by
    intro d hd; simp at hd
  have key : ∀ d, Out.tun d ∈ (handle srv now rand i).2.toList → TunOk srv d := by
    cases i with
    | udp p x =>
      have hp := presS_udp (S := srv) p x
      unfold PresS at hp; exact hp _ h0 rfl
    | tun x =>
      have hp := pres_handleTun (S := srv) x
      unfold Pres at hp; exact hp _ h0
    | tick =>
      have hp := pres_tick (S := srv)
      unfold Pres at hp; exact hp _ h0
  obtain ⟨t, ht, s, hs, hup, hip, hsrc⟩ := key d h
  refine ⟨t, ht, s, hs, hup, ?_, hip, hsrc⟩
  simp only [Ppp.ipUp, Bool.and_eq_true, beq_iff_eq] at hip
  exact hip.1.1

end L2TPD
