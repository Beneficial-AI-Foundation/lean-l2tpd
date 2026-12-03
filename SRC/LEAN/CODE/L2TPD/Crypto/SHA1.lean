import L2TPD.Bytes
namespace L2TPD.Crypto

private def rotl (x : UInt32) (n : UInt32) : UInt32 := (x <<< n) ||| (x >>> (32 - n))

private def padBE (msg : ByteArray) : ByteArray := Id.run do
  let mut m := msg.push 0x80
  while m.size % 64 != 56 do m := m.push 0
  let bits := msg.size * 8
  for i in [0:8] do m := m.push (bits / 2^(8*(7-i)) % 256).toUInt8
  return m

private def wordBE (b : ByteArray) (i : Nat) : UInt32 :=
  (b.get! i).toUInt32 <<< 24 ||| (b.get! (i+1)).toUInt32 <<< 16 |||
  (b.get! (i+2)).toUInt32 <<< 8 ||| (b.get! (i+3)).toUInt32

def sha1 (msg : ByteArray) : ByteArray := Id.run do
  let m := padBE msg
  let mut h : Array UInt32 := #[0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
  for blk in [0:m.size / 64] do
    let mut w : Array UInt32 := Array.mkArray 80 0
    for t in [0:16] do w := w.set! t (wordBE m (blk*64 + 4*t))
    for t in [16:80] do
      w := w.set! t (rotl (w[t-3]! ^^^ w[t-8]! ^^^ w[t-14]! ^^^ w[t-16]!) 1)
    let mut a := h[0]!; let mut b := h[1]!; let mut c := h[2]!; let mut d := h[3]!; let mut e := h[4]!
    for t in [0:80] do
      let (f, k) :=
        if t < 20 then ((b &&& c) ||| ((~~~b) &&& d), (0x5A827999 : UInt32))
        else if t < 40 then (b ^^^ c ^^^ d, 0x6ED9EBA1)
        else if t < 60 then ((b &&& c) ||| (b &&& d) ||| (c &&& d), 0x8F1BBCDC)
        else (b ^^^ c ^^^ d, 0xCA62C1D6)
      let tmp := rotl a 5 + f + e + k + w[t]!
      e := d; d := c; c := rotl b 30; b := a; a := tmp
    h := #[h[0]! + a, h[1]! + b, h[2]! + c, h[3]! + d, h[4]! + e]
  let mut out := ByteArray.empty
  for x in h do
    out := out.push (x >>> 24).toUInt8 |>.push (x >>> 16).toUInt8 |>.push (x >>> 8).toUInt8 |>.push x.toUInt8
  return out

end L2TPD.Crypto
