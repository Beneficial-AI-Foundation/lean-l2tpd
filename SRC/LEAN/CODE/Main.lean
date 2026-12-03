import L2TPD
open L2TPD

@[extern "l2tpd_udp_open"] opaque udpOpen (port : UInt32) : IO UInt32
@[extern "l2tpd_udp_recv"] opaque udpRecv (fd : UInt32) : IO ByteArray
@[extern "l2tpd_udp_send"] opaque udpSend (fd ip port : UInt32) (d : @& ByteArray) : IO Unit
@[extern "l2tpd_tun_open"] opaque tunOpen (name : @& String) : IO UInt32
@[extern "l2tpd_fd_read"] opaque fdRead (fd : UInt32) : IO ByteArray
@[extern "l2tpd_fd_write"] opaque fdWrite (fd : UInt32) (d : @& ByteArray) : IO Unit
@[extern "l2tpd_poll2"] opaque poll2 (a b ms : UInt32) : IO UInt32
@[extern "l2tpd_now_ms"] opaque nowMs : IO UInt64
@[extern "l2tpd_random"] opaque randomBytes (n : UInt32) : IO ByteArray

structure FileCfg where
  cfg : Config
  port : Nat := 1701
  iface : String := "l2tp0"
  prefixLen : Nat := 24

def parseConfig (text : String) : Except String FileCfg := do
  let mut kv : List (String × String) := []
  let mut users : List (String × String) := []
  for raw in text.splitOn "\n" do
    let line := (raw.splitOn "#").head!.trim
    if line.isEmpty then continue
    let words := (line.split (fun c => c == ' ' || c == '\t')).filter (· ≠ "")
    match words with
    | "user" :: u :: pw@(_ :: _) => users := users ++ [(u, " ".intercalate pw)]
    | [k, "=", v] => kv := kv ++ [(k, v)]
    | _ =>
      match line.splitOn "=" with
      | [k, v] => kv := kv ++ [(k.trim, v.trim)]
      | _ => throw s!"cannot parse config line: {line}"
  let get (k : String) : Option String := (kv.find? (·.1 == k)).map (·.2)
  let ip (k d : String) : Except String Nat :=
    match parseIp ((get k).getD d) with
    | some x => pure x
    | none => throw s!"bad IP address for {k}"
  if users.isEmpty then throw "no users defined (add lines like: user alice s3cret)"
  return {
    cfg := { serverIp := ← ip "server_ip" "10.20.0.1", poolStart := ← ip "pool_start" "10.20.0.10",
             poolSize := ((get "pool_size").bind String.toNat?).getD 100,
             dns1 := ← ip "dns1" "1.1.1.1", dns2 := ← ip "dns2" "8.8.8.8", users,
             mru := ((get "mtu").bind String.toNat?).getD 1400 },
    port := ((get "port").bind String.toNat?).getD 1701,
    iface := (get "interface").getD "l2tp0",
    prefixLen := ((get "prefix").bind String.toNat?).getD 24 }

def run (cmd : String) (args : Array String) : IO Unit := do
  let r ← IO.Process.output { cmd, args }
  if r.exitCode != 0 then throw (IO.userError s!"{cmd} {args}: {r.stderr}")

def stamp (s : String) : IO Unit := do
  IO.println s!"[lean-l2tpd] {s}"; (← IO.getStdout).flush

partial def loop (udp tun : UInt32) (srv : Server) : IO Unit := do
  let ready ← poll2 udp tun 500
  let mut srv := srv
  let mut inputs : Array Input := #[]
  if ready &&& 1 != 0 then
    let b ← udpRecv udp
    let ip := b.u32 0; let port := b.u16 4
    inputs := inputs.push (.udp ⟨ip, port⟩ (b.drop 6))
  if ready &&& 2 != 0 then inputs := inputs.push (.tun (← fdRead tun))
  inputs := inputs.push .tick
  for i in inputs do
    let (s', outs) := handle srv (← nowMs).toNat (← randomBytes 64) i
    srv := s'
    for o in outs do
      match o with
      | .udp a d => udpSend udp a.ip.toUInt32 a.port.toUInt32 d
      | .tun d => fdWrite tun d
      | .log s => stamp s
  loop udp tun srv

def main (args : List String) : IO UInt32 := do
  let path := args.headD "/etc/lean-l2tpd.conf"
  let fc ← match parseConfig (← IO.FS.readFile path) with
    | .ok c => pure c
    | .error e => IO.eprintln s!"config error: {e}"; return 1
  let c := fc.cfg
  let tun ← tunOpen fc.iface
  run "ip" #["addr", "flush", "dev", fc.iface]
  run "ip" #["addr", "add", s!"{ipToString c.serverIp}/{fc.prefixLen}", "dev", fc.iface]
  run "ip" #["link", "set", fc.iface, "up", "mtu", toString c.mru]
  let udp ← udpOpen fc.port.toUInt32
  stamp s!"listening on UDP {fc.port}, interface {fc.iface} = {ipToString c.serverIp}, {c.users.length} user(s)"
  loop udp tun { cfg := c }
  return 0
