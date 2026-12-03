import L2TPD.Server
/-! What the server may write to the tunnel interface (the network on the
    server's side). Proved in `L2TPDProofs.Forwarding`. -/
namespace L2TPD

/-! ## Forwarding gate on the real server function `handle` -/

/-- PRIMARY SPEC In one step, whatever the input (a UDP datagram, a packet from the tunnel interface, or a timer tick), every IP packet the server writes to the tunnel interface belongs to a session that, before that step, was up, in the network phase with IP configuration complete, and was assigned exactly the source address the packet carries. -/
def handle_tun_justified_spec : Prop :=
  ∀ (srv : Server) (now : Nat) (rand : ByteArray) (i : Input)
    (d : ByteArray), Out.tun d ∈ (handle srv now rand i).2.toList →
    ∃ t ∈ srv.tunnels, ∃ s ∈ t.sessions,
      s.up = true ∧ s.ppp.phase = .network ∧ s.ppp.ipUp = true ∧
      s.ppp.clientIp = some (d.u32 12)

end L2TPD
