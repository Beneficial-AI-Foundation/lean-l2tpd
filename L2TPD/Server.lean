import L2TPD.Bytes
import L2TPD.Proofs
import L2TPD.Crypto.MSCHAPv2
/-!
  Pure server core: `handle` takes one input event and returns the new state
  plus a list of outputs (UDP datagrams, packets for the TUN device, logs).
  All I/O lives in Main.lean.
-/
namespace L2TPD
open L2TPD.Crypto

structure Addr where
  ip : Nat
  port : Nat
  deriving BEq, Repr, Inhabited

inductive Out
  | udp (a : Addr) (d : ByteArray)
  | tun (d : ByteArray)
  | log (s : String)

structure Config where
  serverIp  : Nat
  poolStart : Nat
  poolSize  : Nat
  dns1 : Nat
  dns2 : Nat
  users : List (String × String)
  hostName : String := "lean-l2tpd"
  mru : Nat := 1400

structure Ppp where
  phase : Phase := .establish
  lcpId : Nat := 1
  lcpOurAcked : Bool := false
  lcpPeerAcked : Bool := false
  sendMru : Bool := true
  magic : Nat := 0
  mru : Nat := 1400
  tries : Nat := 0
  lastSent : Nat := 0
  chapId : Nat := 0
  chapChallenge : ByteArray := .empty
  chapSuccess : ByteArray := .empty
  userName : String := ""
  clientIp : Option Nat := none
  ipcpId : Nat := 1
  ipcpOurAcked : Bool := false
  ipcpPeerAcked : Bool := false
  deriving Inhabited

def Ppp.ipUp (p : Ppp) : Bool := p.phase == .network && p.ipcpOurAcked && p.ipcpPeerAcked

structure Session where
  localSid : Nat
  peerSid : Nat
  up : Bool := false
  ppp : Ppp := {}
  deriving Inhabited

structure Pending where
  ns : Nat
  sid : Nat
  body : ByteArray
  sentAt : Nat
  tries : Nat

structure Tunnel where
  localTid : Nat
  peerTid : Nat
  peer : Addr
  ns : Nat := 0
  nr : Nat := 0
  pending : List Pending := []
  sessions : List Session := []
  lastRx : Nat := 0
  nextSid : Nat := 1

structure Server where
  cfg : Config
  tunnels : List Tunnel := []
  nextTid : Nat := 1

structure World where
  srv : Server
  outs : Array Out := #[]
  now : Nat
  rand : ByteArray
  rpos : Nat := 0

abbrev M := StateM World

def emit (o : Out) : M Unit := modify fun w => { w with outs := w.outs.push o }
def logm (s : String) : M Unit := emit (.log s)
def nowMs : M Nat := return (← get).now
def cfg : M Config := return (← get).srv.cfg

def rnd (n : Nat) : M ByteArray := do
  let w ← get
  let sz := max w.rand.size 1
  let b := ba ((List.range n).map fun i => (w.rand.get! ((w.rpos + i) % sz)).toNat)
  set { w with rpos := w.rpos + n }
  return b

def getTunnel (tid : Nat) : M (Option Tunnel) :=
  return (← get).srv.tunnels.find? (·.localTid == tid)

def putTunnel (t : Tunnel) : M Unit := modify fun w =>
  { w with srv := { w.srv with tunnels := w.srv.tunnels.map fun x => if x.localTid == t.localTid then t else x } }

def dropTunnel (tid : Nat) : M Unit := modify fun w =>
  { w with srv := { w.srv with tunnels := w.srv.tunnels.filter (·.localTid != tid) } }

/-! ### L2TP encoding (RFC 2661 §3) -/

def avp (mand : Bool) (typ : Nat) (v : ByteArray) : ByteArray :=
  be16 ((if mand then 0x8000 else 0) + 6 + v.size) ++ be16 0 ++ be16 typ ++ v

def avpMsg (t : Nat) : ByteArray := avp true 0 (be16 t)

def parseAvps (b : ByteArray) : List (Nat × Nat × ByteArray) := Id.run do
  let mut i := 0
  let mut out := []
  for _ in [0:b.size] do
    if i + 6 > b.size then break
    let len := b.u16 i % 1024
    if len < 6 || i + len > b.size then break
    out := out ++ [(b.u16 (i+2), b.u16 (i+4), b.slice (i+6) (len-6))]
    i := i + len
  return out

def findAvp (avps : List (Nat × Nat × ByteArray)) (typ : Nat) : Option ByteArray :=
  (avps.find? fun (v, t, _) => v == 0 && t == typ).map (·.2.2)

def ctlPacket (t : Tunnel) (sid ns : Nat) (body : ByteArray) : ByteArray :=
  be16 0xC802 ++ be16 (12 + body.size) ++ be16 t.peerTid ++ be16 sid ++ be16 ns ++ be16 t.nr ++ body

/-- Send a reliable control message (queued for retransmission until acked). -/
def sendCtl (t : Tunnel) (sid : Nat) (body : ByteArray) : M Tunnel := do
  emit (.udp t.peer (ctlPacket t sid t.ns body))
  let n ← nowMs
  return { t with ns := nextSeq t.ns, pending := t.pending ++ [⟨t.ns, sid, body, n, 0⟩] }

def sendZlb (t : Tunnel) : M Unit := emit (.udp t.peer (ctlPacket t 0 t.ns .empty))

/-- Ns `a` comes strictly before `b` in 16-bit sequence space. -/
def seqBefore (a b : Nat) : Bool := let d := (b + seqMod - a) % seqMod; 0 < d && d < 32768

/-! ### PPP -/

def pppFrame (t : Tunnel) (s : Session) (proto : Nat) (payload : ByteArray) : ByteArray :=
  be16 0x0002 ++ be16 t.peerTid ++ be16 s.peerSid ++ ba [0xFF, 0x03] ++ be16 proto ++ payload

def sendPpp (t : Tunnel) (s : Session) (proto : Nat) (payload : ByteArray) : M Unit :=
  emit (.udp t.peer (pppFrame t s proto payload))

def cpPacket (code id : Nat) (data : ByteArray) : ByteArray :=
  ba [code, id % 256] ++ be16 (4 + data.size) ++ data

def opt (typ : Nat) (v : ByteArray) : ByteArray := ba [typ, v.size + 2] ++ v

def parseOpts (b : ByteArray) : List (Nat × ByteArray) := Id.run do
  let mut i := 0
  let mut out := []
  for _ in [0:b.size] do
    if i + 2 > b.size then break
    let len := b.u8 (i+1)
    if len < 2 || i + len > b.size then break
    out := out ++ [(b.u8 i, b.slice (i+2) (len-2))]
    i := i + len
  return out

def encOpts (l : List (Nat × ByteArray)) : ByteArray := l.foldl (fun a (t, v) => a ++ opt t v) .empty

def protoLCP := 0xC021
def protoCHAP := 0xC223
def protoIPCP := 0x8021
def protoIP := 0x0021

def sendLcpReq (t : Tunnel) (s : Session) : M Session := do
  let p := s.ppp
  let mruOpt := if p.sendMru then opt 1 (be16 p.mru) else .empty
  let body := mruOpt ++ opt 3 (ba [0xC2, 0x23, 0x81]) ++ opt 5 (be32 p.magic)
  sendPpp t s protoLCP (cpPacket 1 p.lcpId body)
  return { s with ppp := { p with lastSent := (← nowMs), tries := p.tries + 1 } }

def sendChallenge (t : Tunnel) (s : Session) : M Session := do
  let p := s.ppp
  let name := (← cfg).hostName.toUTF8
  sendPpp t s protoCHAP (cpPacket 1 p.chapId (ba [16] ++ p.chapChallenge ++ name))
  return { s with ppp := { p with lastSent := (← nowMs), tries := p.tries + 1 } }

def sendIpcpReq (t : Tunnel) (s : Session) : M Session := do
  let p := s.ppp
  sendPpp t s protoIPCP (cpPacket 1 p.ipcpId (opt 3 (be32 (← cfg).serverIp)))
  return { s with ppp := { p with lastSent := (← nowMs), tries := p.tries + 1 } }

def terminate (t : Tunnel) (s : Session) (why : String) : M Session := do
  sendPpp t s protoLCP (cpPacket 5 (s.ppp.lcpId + 100) why.toUTF8)
  logm s!"session {s.localSid}: terminating ({why})"
  return { s with ppp := { s.ppp with phase := s.ppp.phase.next .down } }

def advance (t : Tunnel) (s : Session) : M Session := do
  let p := s.ppp
  if p.phase == .establish && p.lcpOurAcked && p.lcpPeerAcked then
    let ch ← rnd 16
    let s := { s with ppp := { p with phase := p.phase.next .lcpOpened, chapChallenge := ch,
                                      chapId := (p.lcpId + 1) % 256, tries := 0 } }
    logm s!"session {s.localSid}: LCP open, sending MS-CHAPv2 challenge"
    sendChallenge t s
  else if p.ipUp && p.tries != 0 then
    logm s!"session {s.localSid}: user '{p.userName}' online at {ipToString (p.clientIp.getD 0)}"
    return { s with ppp := { p with tries := 0 } }
  else return s

def handleLcp (t : Tunnel) (s : Session) (pkt : ByteArray) : M Session := do
  let code := pkt.u8 0; let id := pkt.u8 1
  let data := pkt.slice 4 (min (pkt.u16 2) pkt.size - 4)
  let p := s.ppp
  match code with
  | 1 =>
    let opts := parseOpts data
    let rej := opts.filter fun (ty, _) => !(ty == 1 || ty == 2 || ty == 5)
    if rej.isEmpty then
      sendPpp t s protoLCP (cpPacket 2 id data)
      advance t { s with ppp := { p with lcpPeerAcked := true } }
    else
      sendPpp t s protoLCP (cpPacket 4 id (encOpts rej))
      return s
  | 2 => if id == p.lcpId % 256 then advance t { s with ppp := { p with lcpOurAcked := true } } else return s
  | 3 =>
    let mru := (findOpt (parseOpts data) 1).map (·.u16 0)
    sendLcpReq t { s with ppp := { p with lcpId := (p.lcpId + 1) % 256, mru := mru.getD p.mru } }
  | 4 =>
    let opts := parseOpts data
    if opts.any (·.1 == 3) then terminate t s "peer refused MS-CHAPv2"
    else sendLcpReq t { s with ppp := { p with lcpId := (p.lcpId + 1) % 256,
                                               sendMru := p.sendMru && !opts.any (·.1 == 1) } }
  | 5 =>
    sendPpp t s protoLCP (cpPacket 6 id .empty)
    logm s!"session {s.localSid}: peer closed link"
    return { s with ppp := { p with phase := p.phase.next .down } }
  | 6 => return { s with ppp := { p with phase := p.phase.next .down } }
  | 9 =>
    if p.phase != .establish then sendPpp t s protoLCP (cpPacket 10 id (be32 p.magic ++ data.drop 4))
    return s
  | _ => return s
where findOpt (l : List (Nat × ByteArray)) (ty : Nat) := (l.find? (·.1 == ty)).map (·.2)

def usedIps : M (List Nat) := do
  let w ← get
  return w.srv.tunnels.foldl (fun acc t => acc ++ t.sessions.filterMap (·.ppp.clientIp)) []

def handleChap (t : Tunnel) (s : Session) (pkt : ByteArray) : M Session := do
  let p := s.ppp
  let code := pkt.u8 0; let id := pkt.u8 1
  if code != 2 || id != p.chapId then return s
  if p.phase == .network then          -- our Success was lost; repeat it
    sendPpp t s protoCHAP (cpPacket 3 id p.chapSuccess); return s
  if p.phase != .authenticate then return s
  let len := min (pkt.u16 2) pkt.size
  let vs := pkt.u8 4
  let fail (why : String) : M Session := do
    let msg := s!"E=691 R=0 C={toHex p.chapChallenge} V=3 M=Authentication failed"
    sendPpp t s protoCHAP (cpPacket 4 id msg.toUTF8)
    logm s!"session {s.localSid}: auth failed: {why}"
    terminate t { s with ppp := { p with phase := p.phase.next .authFail } } "authentication failed"
  if vs != 49 || len < 5 + 49 then return ← fail "malformed response"
  let value := pkt.slice 5 49
  let peerCh := value.slice 0 16
  let ntResp := value.slice 24 24
  let rawName := (String.fromUTF8? (pkt.slice 54 (len - 54))).getD ""
  let user := stripDomain rawName
  match (← cfg).users.find? (·.1 == user) with
  | none => fail s!"unknown user '{user}'"
  | some (_, pw) =>
    let h := ntPasswordHash pw
    let expect := generateNTResponse p.chapChallenge peerCh rawName h
    if !ctEq expect ntResp then return ← fail s!"wrong password for '{user}'"
    let c ← cfg
    match poolAlloc c.poolStart c.poolSize (← usedIps) with
    | none => fail "IP pool exhausted"
    | some ip =>
      let msg := (authenticatorResponse h ntResp peerCh p.chapChallenge rawName ++ " M=Welcome").toUTF8
      sendPpp t s protoCHAP (cpPacket 3 id msg)
      let p' : Ppp := { p with phase := p.phase.next PEvent.authOk }
      let p' := { p' with userName := user }
      let p' := { p' with clientIp := some ip, chapSuccess := msg, tries := 0 }
      let s := { s with ppp := p' }
      logm s!"session {s.localSid}: '{user}' authenticated, assigning {ipToString ip}"
      sendIpcpReq t s

def handleIpcp (t : Tunnel) (s : Session) (pkt : ByteArray) : M Session := do
  let p := s.ppp
  if p.phase != .network then return s
  let code := pkt.u8 0; let id := pkt.u8 1
  let data := pkt.slice 4 (min (pkt.u16 2) pkt.size - 4)
  let c ← cfg
  match code with
  | 1 =>
    let opts := parseOpts data
    let want : Nat → Option Nat
      | 3 => p.clientIp | 129 => some c.dns1 | 131 => some c.dns2 | _ => none
    let rej := opts.filter fun (ty, _) => (want ty).isNone
    let nak := opts.filterMap fun (ty, v) =>
      match want ty with
      | some x => if v.size == 4 && v.u32 0 == x then none else some (ty, be32 x)
      | none => none
    if !rej.isEmpty then sendPpp t s protoIPCP (cpPacket 4 id (encOpts rej)); return s
    else if !nak.isEmpty then sendPpp t s protoIPCP (cpPacket 3 id (encOpts nak)); return s
    else
      sendPpp t s protoIPCP (cpPacket 2 id data)
      advance t { s with ppp := { p with ipcpPeerAcked := true } }
  | 2 => if id == p.ipcpId then advance t { s with ppp := { p with ipcpOurAcked := true } } else return s
  | 5 => sendPpp t s protoIPCP (cpPacket 6 id .empty); return s
  | _ => return s

def handlePpp (t : Tunnel) (s : Session) (f : ByteArray) : M Session := do
  let i := if f.u8 0 == 0xFF && f.u8 1 == 0x03 then 2 else 0
  let (proto, j) := if f.u8 i % 2 == 1 then (f.u8 i, i + 1) else (f.u16 i, i + 2)
  let payload := f.drop j
  if proto == protoLCP then handleLcp t s payload
  else if proto == protoCHAP then handleChap t s payload
  else if proto == protoIPCP then handleIpcp t s payload
  else if proto == protoIP then
    -- Forward only for authenticated, configured sessions, and only from the
    -- address we assigned (no source-address spoofing).
    if s.ppp.ipUp && payload.size ≥ 20 && payload.u8 0 / 16 == 4 &&
       some (payload.u32 12) == s.ppp.clientIp then emit (.tun payload)
    return s
  else
    if s.ppp.phase != .establish && s.ppp.phase != .dead then
      sendPpp t s protoLCP (cpPacket 8 (s.ppp.lcpId + 50) (be16 proto ++ payload))
    return s

/-! ### Control messages -/

def closeSession (t : Tunnel) (s : Session) (notify : Bool) : M Tunnel := do
  let t := { t with sessions := t.sessions.filter (·.localSid != s.localSid) }
  if notify then
    logm s!"session {s.localSid}: closed"
    sendCtl t s.peerSid (avpMsg 14 ++ avp true 1 (be16 3) ++ avp true 14 (be16 s.localSid))
  else return t

def processCtl (t : Tunnel) (sid : Nat) (avps : List (Nat × Nat × ByteArray)) : M (Option Tunnel) := do
  let mt := ((findAvp avps 0).map (·.u16 0)).getD 0
  match mt with
  | 3 => logm s!"tunnel {t.localTid}: established with {ipToString t.peer.ip}"; return t
  | 4 =>
    sendZlb t
    logm s!"tunnel {t.localTid}: closed by peer"
    return none
  | 10 =>
    let peerSid := ((findAvp avps 14).map (·.u16 0)).getD 0
    let magic ← rnd 4
    let s : Session := { localSid := t.nextSid, peerSid,
                         ppp := { magic := magic.u32 0, mru := (← cfg).mru } }
    let t := { t with nextSid := t.nextSid % 65535 + 1, sessions := t.sessions ++ [s] }
    sendCtl t peerSid (avpMsg 11 ++ avp true 14 (be16 s.localSid))
  | 12 =>
    match t.sessions.find? (·.localSid == sid) with
    | none => return t
    | some s =>
      let s ← sendLcpReq t { s with up := true }
      return some { t with sessions := t.sessions.map fun x => if x.localSid == sid then s else x }
  | 14 =>
    match t.sessions.find? (·.localSid == sid) with
    | none => return t
    | some s => closeSession t s false
  | _ => return t

def handleControl (peer : Addr) (pkt : ByteArray) : M Unit := do
  if pkt.size < 12 then return
  let len := min (pkt.u16 2) pkt.size
  let tid := pkt.u16 4; let sid := pkt.u16 6; let ns := pkt.u16 8; let nr := pkt.u16 10
  let avps := parseAvps (pkt.slice 12 (len - 12))
  let mt := ((findAvp avps 0).map (·.u16 0)).getD 0
  let peerTid := ((findAvp avps 9).map (·.u16 0)).getD 0
  -- Locate (or create) the tunnel.
  let existing ← if tid != 0 then getTunnel tid else
    pure ((← get).srv.tunnels.find? (fun t => t.peer == peer && t.peerTid == peerTid))
  let t ← match existing with
    | some t => if t.peer == peer then pure (some t) else pure none
    | none =>
      if tid == 0 && mt == 1 && peerTid != 0 then do
        let w ← get
        let used := w.srv.tunnels.map (·.localTid)
        let localTid := ((List.range 65535).map (fun i => (w.srv.nextTid + i) % 65535 + 1)).find?
                          (!used.contains ·) |>.getD 1
        set { w with srv := { w.srv with nextTid := localTid % 65535 + 1 } }
        let t : Tunnel := { localTid, peerTid, peer, nr := nextSeq ns, lastRx := (← nowMs) }
        modify fun w => { w with srv := { w.srv with tunnels := w.srv.tunnels ++ [t] } }
        logm s!"tunnel {localTid}: SCCRQ from {ipToString peer.ip}:{peer.port}"
        let c ← cfg
        let t ← sendCtl t 0 (avpMsg 2 ++ avp true 2 (be16 0x0100) ++ avp true 3 (be32 3) ++
            avp true 4 (be32 0) ++ avp false 6 (be16 0x0100) ++ avp true 7 c.hostName.toUTF8 ++
            avp false 8 "lean-l2tpd".toUTF8 ++ avp true 9 (be16 localTid) ++ avp true 10 (be16 8))
        putTunnel t
        pure none
      else pure none
  let some t := t | return
  -- Acknowledgement processing: drop everything the peer has received.
  let t := { t with pending := t.pending.filter (fun m => !seqBefore m.ns nr), lastRx := (← nowMs) }
  if avps.isEmpty then putTunnel t; return   -- ZLB
  if acceptCtl t.nr ns then
    let t := { t with nr := nextSeq t.nr }
    let ns0 := t.ns
    match ← processCtl t sid avps with
    | none => dropTunnel t.localTid
    | some t' =>
      if t'.ns == ns0 then sendZlb t'
      putTunnel t'
  else
    sendZlb t   -- duplicate or out of order: re-acknowledge
    putTunnel t

def handleData (peer : Addr) (pkt : ByteArray) : M Unit := do
  let flags := pkt.u16 0
  let mut i := 2
  if flags &&& 0x4000 != 0 then i := i + 2
  let tid := pkt.u16 i; let sid := pkt.u16 (i+2)
  i := i + 4
  if flags &&& 0x0800 != 0 then i := i + 4
  if flags &&& 0x0200 != 0 then i := i + 2 + pkt.u16 i
  if i > pkt.size then return
  let some t ← getTunnel tid | return
  if !(t.peer == peer) then return
  let some s := t.sessions.find? (·.localSid == sid) | return
  if !s.up then return
  let s' ← handlePpp t s (pkt.drop i)
  let t := { t with lastRx := (← nowMs), sessions := t.sessions.map fun x => if x.localSid == sid then s' else x }
  if s'.ppp.phase == .dead then putTunnel (← closeSession t s' true) else putTunnel t

def handleUdp (peer : Addr) (pkt : ByteArray) : M Unit := do
  if pkt.size < 6 then return
  let flags := pkt.u16 0
  if flags % 16 != 2 then return            -- L2TP version 2 only
  if flags &&& 0x8000 != 0 then handleControl peer pkt else handleData peer pkt

def handleTun (pkt : ByteArray) : M Unit := do
  if pkt.size < 20 || pkt.u8 0 / 16 != 4 then return
  let dst := pkt.u32 16
  for t in (← get).srv.tunnels do
    for s in t.sessions do
      if s.ppp.ipUp && s.ppp.clientIp == some dst then
        sendPpp t s protoIP pkt
        return

/-- Timers: control retransmission (RFC 2661 §5.8), keepalive HELLO,
    and PPP Configure-Request / Challenge restarts (RFC 1661 §4.6). -/
def tick : M Unit := do
  let n ← nowMs
  for t0 in (← get).srv.tunnels do
    let mut t := t0
    let mut dead := false
    let mut pend := []
    for m in t.pending do
      if n ≥ m.sentAt + 1000 * 2 ^ (min m.tries 3) then
        if m.tries ≥ 5 then dead := true
        emit (.udp t.peer (ctlPacket t m.sid m.ns m.body))
        pend := pend ++ [{ m with sentAt := n, tries := m.tries + 1 }]
      else pend := pend ++ [m]
    t := { t with pending := pend }
    if dead || n ≥ t.lastRx + 180000 then
      logm s!"tunnel {t.localTid}: peer unresponsive, dropping"
      dropTunnel t.localTid
      continue
    if t.pending.isEmpty && n ≥ t.lastRx + 60000 then
      t ← sendCtl t 0 (avpMsg 6)
      t := { t with lastRx := n }
    let mut ss := []
    for s0 in t.sessions do
      let mut s := s0
      let p := s.ppp
      if s.up && n ≥ p.lastSent + 3000 then
        if p.tries ≥ 10 && p.phase != .network then
          s := { s with ppp := { p with phase := .dead } }
        else if p.phase == .establish && !p.lcpOurAcked then s ← sendLcpReq t s
        else if p.phase == .authenticate then s ← sendChallenge t s
        else if p.phase == .network && !p.ipcpOurAcked then s ← sendIpcpReq t s
      ss := ss ++ [s]
    t := { t with sessions := ss }
    for s in ss do
      if s.ppp.phase == .dead || s.ppp.phase == .terminate && n ≥ s.ppp.lastSent + 3000 then
        t ← closeSession t s true
    putTunnel t

inductive Input
  | udp (peer : Addr) (data : ByteArray)
  | tun (data : ByteArray)
  | tick

def handle (srv : Server) (now : Nat) (rand : ByteArray) (i : Input) : Server × Array Out :=
  let act : M Unit := match i with
    | .udp p d => handleUdp p d
    | .tun d => handleTun d
    | .tick => tick
  let ((), w) := act.run { srv, now, rand }
  (w.srv, w.outs)

end L2TPD
