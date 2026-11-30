#!/usr/bin/env python3
"""Reference side of the crypto conformance harness.

  reference.py gen <seed> <outdir>    write cases.tsv and expected.tsv (needs pycryptodome)
  reference.py compare <outdir>       compare expected.tsv with lean.tsv (stdlib only)

Reference implementations:
  SHA-1            hashlib (OpenSSL)
  MD4, DES         pycryptodome (pinned in run.sh)
  MS-CHAPv2 steps  RFC 2759 §8, composed from the above; user-name domain
                   stripping as pppd chap_ms.c ChallengeHash (text after the
                   last backslash); passwords encoded as real UTF-16LE.
Comparison rule: exact string equality of the hex (or "S=...") output.
"""
import random, sys, os

MAGIC1 = b"Magic server to client signing constant"
MAGIC2 = b"Pad to make it do more than one iteration"


def md4(b):
    from Crypto.Hash import MD4
    return MD4.new(b).digest()

def sha1(b):
    import hashlib
    return hashlib.sha1(b).digest()

def des(key8, block):
    from Crypto.Cipher import DES
    return DES.new(key8, DES.MODE_ECB).encrypt(block)

def str_to_key(s):
    """7-byte key to 8-byte DES key (Samba's str_to_key)."""
    k = [s[0] >> 1,
         ((s[0] & 0x01) << 6) | (s[1] >> 2),
         ((s[1] & 0x03) << 5) | (s[2] >> 3),
         ((s[2] & 0x07) << 4) | (s[3] >> 4),
         ((s[3] & 0x0F) << 3) | (s[4] >> 5),
         ((s[4] & 0x1F) << 2) | (s[5] >> 6),
         ((s[5] & 0x3F) << 1) | (s[6] >> 7),
         s[6] & 0x7F]
    return bytes((x << 1) & 0xFE for x in k)

def nthash(pw): return md4(pw.encode("utf-16-le"))
def strip_domain(u): return u.rsplit("\\", 1)[-1]
def chalhash(pc, ac, u): return sha1(pc + ac + strip_domain(u).encode("utf-8"))[:8]
def chalresp(c, h):
    z = h + bytes(5)
    return b"".join(des(str_to_key(z[i:i + 7]), c) for i in (0, 7, 14))
def ntresp(ac, pc, u, pw): return chalresp(chalhash(pc, ac, u), nthash(pw))
def authresp(pw, nt, pc, ac, u):
    d = sha1(md4(nthash(pw)) + nt + MAGIC1)
    return "S=" + sha1(d + chalhash(pc, ac, u) + MAGIC2).hex().upper()

H = lambda b: b.hex()
S = lambda s: s.encode("utf-8").hex()

def reference(fn, a):
    x = bytes.fromhex
    t = lambda h: x(h).decode("utf-8")
    if fn == "md4": r = md4(x(a[0]))
    elif fn == "sha1": r = sha1(x(a[0]))
    elif fn == "des": r = des(x(a[0]), x(a[1]))
    elif fn == "des7": r = des(str_to_key(x(a[0])), x(a[1]))
    elif fn == "nthash": r = nthash(t(a[0]))
    elif fn == "chalhash": r = chalhash(x(a[0]), x(a[1]), t(a[2]))
    elif fn == "chalresp": r = chalresp(x(a[0]), x(a[1]))
    elif fn == "ntresp": r = ntresp(x(a[0]), x(a[1]), t(a[2]), t(a[3]))
    elif fn == "authresp": return authresp(t(a[0]), x(a[1]), x(a[2]), x(a[3]), t(a[4]))
    else: raise ValueError(fn)
    return r.hex().upper()

# Strings that exercise encoding: ASCII, Latin-1, other BMP scripts, characters
# outside the BMP (need UTF-16 surrogate pairs), combining marks, long input.
SPECIAL_PW = ["", "a", "clientPass", "pass word", "päss", "Ünïcødé", "密码", "пароль",
              "🔑key", "😀", "a😀b", "é", " ", "a" * 256, "x" * 127]
SPECIAL_USER = ["User", "", "DOMAIN\\user", "a\\b\\c", "\\", "user\\", "üser", "用户",
                "🙂", "WORKGROUP\\Ünïcødé"]
ALPHABET = ([chr(c) for c in range(0x20, 0x7F)] + list("äöüßéñçø") + list("中文字符")
            + list("абвгд") + ["😀", "🔑", "𝔸", "🙂"])

def gen(seed):
    r = random.Random(seed)
    rb = lambda n: bytes(r.getrandbits(8) for _ in range(n))
    rs = lambda n: "".join(r.choice(ALPHABET) for _ in range(n))
    cases = []
    add = lambda fn, *args: cases.append((f"{fn}-{len(cases)}", fn, list(args)))
    for fn in ("md4", "sha1"):
        add(fn, S("abc"))
        add(fn, S("1234567890" * 8))
        for n in range(0, 201): add(fn, H(rb(n)))          # every padding boundary
        for _ in range(50): add(fn, H(rb(r.randrange(201, 2000))))
    for k in ("0000000000000000", "FFFFFFFFFFFFFFFF", "0101010101010101", "FEFEFEFEFEFEFEFE",
              "1F1F1F1F0E0E0E0E", "0123456789ABCDEF"):
        for blk in ("0000000000000000", "FFFFFFFFFFFFFFFF", "0123456789ABCDEF"):
            add("des", k, blk)
    for _ in range(200): add("des", H(rb(8)), H(rb(8)))
    add("des7", "00000000000000", "0000000000000000")
    add("des7", "FFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF")
    for _ in range(200): add("des7", H(rb(7)), H(rb(8)))
    for p in SPECIAL_PW: add("nthash", S(p))
    for _ in range(100): add("nthash", S(rs(r.randrange(0, 40))))
    for u in SPECIAL_USER: add("chalhash", H(rb(16)), H(rb(16)), S(u))
    for _ in range(50): add("chalhash", H(rb(16)), H(rb(16)), S(rs(r.randrange(0, 20))))
    for _ in range(100): add("chalresp", H(rb(8)), H(rb(16)))
    # RFC 2759 §9.2 vectors
    ac = "5B5D7C7D7B3F2F3E3C2C602132262628"; pc = "21402324255E262A28295F2B3A337C7E"
    add("chalhash", pc, ac, S("User"))
    add("nthash", S("clientPass"))
    add("ntresp", ac, pc, S("User"), S("clientPass"))
    add("authresp", S("clientPass"), "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF", pc, ac, S("User"))
    for _ in range(100):
        u = r.choice(SPECIAL_USER + [rs(r.randrange(1, 15))])
        p = r.choice(SPECIAL_PW + [rs(r.randrange(1, 20))])
        add("ntresp", H(rb(16)), H(rb(16)), S(u), S(p))
        add("authresp", S(p), H(rb(24)), H(rb(16)), H(rb(16)), S(u))
    return cases

def main():
    mode = sys.argv[1]
    if mode == "gen":
        seed, out = int(sys.argv[2]), sys.argv[3]
        cases = gen(seed)
        with open(os.path.join(out, "cases.tsv"), "w") as f, \
             open(os.path.join(out, "expected.tsv"), "w") as g:
            for cid, fn, args in cases:
                f.write("\t".join([cid, fn] + args) + "\n")
                g.write(f"{cid}\t{reference(fn, args)}\n")
        print(f"seed {seed}: {len(cases)} cases")
    elif mode == "compare":
        out = sys.argv[2]
        rd = lambda n: dict(l.rstrip("\n").split("\t", 1) for l in open(os.path.join(out, n)) if l.strip())
        exp, got = rd("expected.tsv"), rd("lean.tsv")
        cases = {l.split("\t", 1)[0]: l.rstrip("\n").split("\t") for l in open(os.path.join(out, "cases.tsv"))}
        per, bad = {}, []
        for cid, e in exp.items():
            fn = cases[cid][1]
            ok = got.get(cid) == e
            p = per.setdefault(fn, [0, 0]); p[0 if ok else 1] += 1
            if not ok: bad.append((cid, cases[cid], e, got.get(cid, "<missing>")))
        for fn, (ok, ko) in per.items(): print(f"{fn:9} agree {ok:4}  differ {ko:4}")
        with open(os.path.join(out, "divergences.tsv"), "w") as f:
            for cid, c, e, g in bad: f.write(f"{cid}\t{c[1]}\t{' '.join(c[2:])}\texpected={e}\tlean={g}\n")
        print(f"total {len(exp)}  divergences {len(bad)}")
        sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()
