import L2TPD.Bytes
namespace L2TPD.Crypto

private def rotl (x : UInt32) (n : UInt32) : UInt32 := (x <<< n) ||| (x >>> (32 - n))

private def wordLE (b : ByteArray) (i : Nat) : UInt32 :=
  (b.get! i).toUInt32 ||| (b.get! (i+1)).toUInt32 <<< 8 |||
  (b.get! (i+2)).toUInt32 <<< 16 ||| (b.get! (i+3)).toUInt32 <<< 24

def md4 (msg : ByteArray) : ByteArray := Id.run do
  let mut m := msg.push 0x80
  while m.size % 64 != 56 do m := m.push 0
  let bits := msg.size * 8
  for i in [0:8] do m := m.push (bits / 2^(8*i) % 256).toUInt8
  let mut h : Array UInt32 := #[0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
  let r2 : Array Nat := #[0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15]
  let r3 : Array Nat := #[0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15]
  for blk in [0:m.size / 64] do
    let x : Array UInt32 := (List.range 16).toArray.map (fun t => wordLE m (blk*64 + 4*t))
    let mut s : Array UInt32 := h   -- [a,b,c,d]
    for i in [0:48] do
      let round := i / 16
      let j := i % 16
      -- register rotation: step j updates register (4 - j%4) % 4 in a,d,c,b order
      let ai := (4 - j % 4) % 4
      let a := s[ai]!; let b := s[(ai+1)%4]!; let c := s[(ai+2)%4]!; let d := s[(ai+3)%4]!
      let (f, k, sh) :=
        if round == 0 then
          ((b &&& c) ||| ((~~~b) &&& d), x[j]!, (#[3,7,11,19] : Array UInt32)[j%4]!)
        else if round == 1 then
          ((b &&& c) ||| (b &&& d) ||| (c &&& d) + 0, x[r2[j]!]! + 0x5A827999, (#[3,5,9,13] : Array UInt32)[j%4]!)
        else
          (b ^^^ c ^^^ d, x[r3[j]!]! + 0x6ED9EBA1, (#[3,9,11,15] : Array UInt32)[j%4]!)
      s := s.set! ai (rotl (a + f + k) sh)
    h := #[h[0]! + s[0]!, h[1]! + s[1]!, h[2]! + s[2]!, h[3]! + s[3]!]
  let mut out := ByteArray.empty
  for v in h do
    out := out.push v.toUInt8 |>.push (v >>> 8).toUInt8 |>.push (v >>> 16).toUInt8 |>.push (v >>> 24).toUInt8
  return out

end L2TPD.Crypto
