/-! Byte helpers. Network order is big-endian. -/
namespace L2TPD

def ba (l : List Nat) : ByteArray := ⟨(l.map Nat.toUInt8).toArray⟩

def _root_.ByteArray.u8 (b : ByteArray) (i : Nat) : Nat := (b.get! i).toNat
def _root_.ByteArray.u16 (b : ByteArray) (i : Nat) : Nat := b.u8 i * 256 + b.u8 (i+1)
def _root_.ByteArray.u32 (b : ByteArray) (i : Nat) : Nat := b.u16 i * 65536 + b.u16 (i+2)
def _root_.ByteArray.slice (b : ByteArray) (i n : Nat) : ByteArray := b.extract i (i+n)
def _root_.ByteArray.drop (b : ByteArray) (i : Nat) : ByteArray := b.extract i b.size

def be16 (n : Nat) : ByteArray := ba [n / 256 % 256, n % 256]
def be32 (n : Nat) : ByteArray := ba [n / 2^24 % 256, n / 2^16 % 256, n / 256 % 256, n % 256]

def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (55 + n)

def toHex (b : ByteArray) : String :=
  b.toList.foldl (fun s x => s.push (hexDigit (x.toNat / 16)) |>.push (hexDigit (x.toNat % 16))) ""

def ipToString (ip : Nat) : String :=
  s!"{ip / 2^24 % 256}.{ip / 2^16 % 256}.{ip / 256 % 256}.{ip % 256}"

def parseIp (s : String) : Option Nat :=
  match (s.trim.splitOn ".").mapM String.toNat? with
  | some [a, b, c, d] =>
    if a < 256 ∧ b < 256 ∧ c < 256 ∧ d < 256 then some (((a * 256 + b) * 256 + c) * 256 + d) else none
  | _ => none

end L2TPD
