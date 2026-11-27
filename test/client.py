#!/usr/bin/env python3
"""Independent L2TP + PPP + MS-CHAPv2 test client (behaves like Windows' built-in client)."""
import socket, struct, sys, os, hashlib, time
from Crypto.Hash import MD4
from Crypto.Cipher import DES

SERVER = (sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1", 1701)
USER = sys.argv[2] if len(sys.argv) > 2 else "alice"
PASS = sys.argv[3] if len(sys.argv) > 3 else "correct horse"
EXPECT_FAIL = len(sys.argv) > 4 and sys.argv[4] == "fail"

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 0)); s.settimeout(3)
my_tid, my_sid = 7, 5
st = {"ns": 0, "nr": 0, "tid": 0, "sid": 0}

def avp(t, v, m=True): return struct.pack("!HHH", (0x8000 if m else 0) | (6 + len(v)), 0, t) + v
def ctl(avps, sid=0):
    body = b"".join(avps)
    pkt = struct.pack("!HHHHHH", 0xC802, 12 + len(body), st["tid"], sid, st["ns"], st["nr"]) + body
    if avps: st["ns"] += 1
    s.sendto(pkt, SERVER)
def parse_avps(b):
    out, i = {}, 0
    while i + 6 <= len(b):
        l = struct.unpack("!H", b[i:i+2])[0] & 0x3FF
        out[struct.unpack("!H", b[i+4:i+6])[0]] = b[i+6:i+l]; i += l
    return out
def ppp(proto, payload):
    s.sendto(struct.pack("!HHH", 0x0002, st["tid"], st["sid"]) + b"\xff\x03" + struct.pack("!H", proto) + payload, SERVER)
def cp(code, ident, data): return struct.pack("!BBH", code, ident, 4 + len(data)) + data
def opt(t, v): return bytes([t, len(v) + 2]) + v

def recv():
    """Return ('ctl', msgtype, avps) or ('ppp', proto, payload). Acks control messages."""
    while True:
        d, _ = s.recvfrom(65536)
        flags = struct.unpack("!H", d[:2])[0]
        if flags & 0x8000:
            ln, tid, sid, ns, nr = struct.unpack("!HHHHH", d[2:12])
            avps = parse_avps(d[12:ln])
            if not avps: continue                      # ZLB
            if ns == st["nr"]: st["nr"] = (st["nr"] + 1) % 65536
            ctl([])                                    # ack
            return ("ctl", struct.unpack("!H", avps[0])[0], avps)
        tid, sid = struct.unpack("!HH", d[2:6]); f = d[6:]
        if f[:2] == b"\xff\x03": f = f[2:]
        return ("ppp", struct.unpack("!H", f[:2])[0], f[2:])

def expect(pred, what):
    end = time.time() + 8
    while time.time() < end:
        try: m = recv()
        except TimeoutError: continue
        if m[0] == "ppp" and m[1] == 0xC021 and m[2][0] == 1 and not pred(m):
            assert b"\x03\x05\xc2\x23\x81" in m[2], "server must request MS-CHAPv2"
            ppp(0xC021, cp(2, m[2][1], m[2][4:])); st["lcp_req"] = True   # ack server's LCP request
            continue
        if pred(m): return m
    raise SystemExit(f"FAIL: timed out waiting for {what}")

def ok(msg): print("  ok -", msg)

# --- L2TP tunnel + session -------------------------------------------------
ctl([avp(0, b"\x00\x01"), avp(2, b"\x01\x00"), avp(3, struct.pack("!I", 3)),
     avp(7, b"testclient"), avp(9, struct.pack("!H", my_tid)), avp(10, struct.pack("!H", 8))])
m = expect(lambda m: m[0] == "ctl" and m[1] == 2, "SCCRP")
st["tid"] = struct.unpack("!H", m[2][9])[0]; ok(f"SCCRP, server tunnel id {st['tid']}")
ctl([avp(0, b"\x00\x03"), avp(3, struct.pack("!I", 3))])
ctl([avp(0, b"\x00\x0a"), avp(14, struct.pack("!H", my_sid)), avp(15, struct.pack("!I", 1))])
m = expect(lambda m: m[0] == "ctl" and m[1] == 11, "ICRP")
st["sid"] = struct.unpack("!H", m[2][14])[0]; ok(f"ICRP, server session id {st['sid']}")
ctl([avp(0, b"\x00\x0c"), avp(24, struct.pack("!I", 100000000)), avp(19, struct.pack("!I", 1))], sid=st["sid"])

# --- LCP --------------------------------------------------------------------
magic = os.urandom(4)
ppp(0xC021, cp(1, 1, opt(1, b"\x05\x78") + opt(5, magic) + opt(7, b"") + opt(8, b"") + opt(13, b"\x06")))
m = expect(lambda m: m[0] == "ppp" and m[1] == 0xC021 and m[2][0] == 4, "LCP Configure-Reject")
ok("server rejected PFC/ACFC/Callback as expected")
ppp(0xC021, cp(1, 2, opt(1, b"\x05\x78") + opt(5, magic)))
expect(lambda m: m[0] == "ppp" and m[1] == 0xC021 and m[2][0] == 2, "LCP Configure-Ack")
if not st.get("lcp_req"):
    expect(lambda m: False if not st.get("lcp_req") else True, "server LCP request")
ok("LCP open, server asked for MS-CHAPv2")
ppp(0xC021, cp(9, 9, magic + b"ping"))
_, _, p = expect(lambda m: m[0] == "ppp" and m[1] == 0xC021 and m[2][0] == 10, "LCP Echo-Reply")
ok("LCP echo reply")

# --- MS-CHAPv2 (RFC 2759), computed independently ---------------------------
_, _, p = expect(lambda m: m[0] == "ppp" and m[1] == 0xC223 and m[2][0] == 1, "CHAP Challenge")
cid, auth_ch = p[1], p[5:21]
peer_ch = os.urandom(16)
pwhash = MD4.new(PASS.encode("utf-16le")).digest()
ch_hash = hashlib.sha1(peer_ch + auth_ch + USER.split("\\")[-1].encode()).digest()[:8]
def des7(k7, data):
    n = int.from_bytes(k7, "big"); k8 = bytes((((n >> (49 - 7*i)) & 0x7F) << 1) for i in range(8))
    return DES.new(k8, DES.MODE_ECB).encrypt(data)
z = pwhash + b"\0" * 5
nt = des7(z[0:7], ch_hash) + des7(z[7:14], ch_hash) + des7(z[14:21], ch_hash)
value = peer_ch + b"\0" * 8 + nt + b"\0"
ppp(0xC223, cp(2, cid, bytes([49]) + value + USER.encode()))
_, _, p = expect(lambda m: m[0] == "ppp" and m[1] == 0xC223 and m[2][0] in (3, 4), "CHAP result")
if p[0] == 4:
    if EXPECT_FAIL: ok("wrong password rejected: " + p[4:].decode()); print("PASS"); sys.exit(0)
    raise SystemExit("FAIL: authentication rejected: " + p[4:].decode())
if EXPECT_FAIL: raise SystemExit("FAIL: wrong password was accepted!")
d = hashlib.sha1(MD4.new(pwhash).digest() + nt + b"Magic server to client signing constant").digest()
want = "S=" + hashlib.sha1(d + ch_hash + b"Pad to make it do more than one iteration").hexdigest().upper()
assert p[4:].decode().startswith(want), "server authenticator response wrong"
ok("MS-CHAPv2 success, server proved it knows the password")

# --- IPCP -------------------------------------------------------------------
ppp(0xC021, cp(1, 3, b"")) if False else None
ppp(0x80FD, cp(1, 1, opt(18, b"\x00\x00\x00\x01")))      # CCP, like Windows does
ppp(0x8021, cp(1, 1, opt(3, bytes(4)) + opt(129, bytes(4)) + opt(131, bytes(4)) + opt(130, bytes(4))))
my_ip = dns = None; acked = server_acked = False; ident = 1
while not (acked and server_acked):
    _, proto, p = expect(lambda m: m[0] == "ppp" and m[1] in (0x8021, 0xC021), "IPCP")
    if proto == 0xC021:
        if p[0] == 8: ok("CCP protocol-rejected (fine, IPsec encrypts)")
        continue
    if p[0] == 1: ppp(0x8021, cp(2, p[1], p[4:])); server_acked = True
    elif p[0] == 4:
        ident += 1; ppp(0x8021, cp(1, ident, opt(3, bytes(4)) + opt(129, bytes(4)) + opt(131, bytes(4))))
    elif p[0] == 3:
        o = {p[i]: p[i+2:i+p[i+1]] for i in [4]} ; i = 4; o = {}
        while i < len(p): o[p[i]] = p[i+2:i+p[i+1]]; i += p[i+1]
        my_ip, dns = o[3], o.get(129)
        ident += 1; ppp(0x8021, cp(1, ident, opt(3, my_ip) + opt(129, o[129]) + opt(131, o[131])))
    elif p[0] == 2: acked = True
ok(f"IPCP up: client IP {socket.inet_ntoa(my_ip)}, DNS {socket.inet_ntoa(dns)}")

# --- Data path: ping the server's tunnel address through the kernel ----------
def csum(b):
    if len(b) % 2: b += b"\0"
    t = sum(struct.unpack(f"!{len(b)//2}H", b)); t = (t >> 16) + (t & 0xFFFF); t += t >> 16
    return (~t) & 0xFFFF
def icmp_echo(src, dst, seq):
    ic = struct.pack("!BBHHH", 8, 0, 0, 0x1234, seq) + b"lean-l2tpd test"
    ic = ic[:2] + struct.pack("!H", csum(ic)) + ic[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(ic), seq, 0, 64, 1, 0, src, dst)
    return ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + ic
server_ip = socket.inet_aton("10.20.0.1")
ppp(0x0021, icmp_echo(my_ip, server_ip, 1))
_, _, p = expect(lambda m: m[0] == "ppp" and m[1] == 0x0021 and m[2][20] == 0, "ICMP echo reply")
assert p[16:20] == my_ip
ok("ping through tunnel: kernel replied via TUN -> lean-l2tpd -> client")

ppp(0x0021, icmp_echo(socket.inet_aton("10.20.0.99"), server_ip, 2))   # spoofed source
try:
    expect(lambda m: m[0] == "ppp" and m[1] == 0x0021, "nothing"); raise SystemExit("FAIL: spoofed packet forwarded")
except SystemExit as e:
    if "spoofed" in str(e): raise
    ok("spoofed source address dropped")

ctl([avp(0, b"\x00\x04"), avp(1, b"\x00\x01"), avp(9, struct.pack("!H", my_tid))])
print("PASS")
