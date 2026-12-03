import L2TPD.Crypto.SHA1
import L2TPD.Crypto.MD4
import L2TPD.Crypto.DES
/-! MS-CHAPv2 server-side computations (RFC 2759). -/
namespace L2TPD.Crypto

/-- UTF-16LE encoding. Characters outside the Basic Multilingual Plane
    (above U+FFFF, e.g. emoji) become a surrogate pair, as Windows, macOS and
    iOS encode them when hashing the password. -/
def utf16le (s : String) : ByteArray :=
  let unit (b : ByteArray) (u : Nat) := b.push (u % 256).toUInt8 |>.push (u / 256 % 256).toUInt8
  s.toList.foldl (fun b c =>
    let n := c.toNat
    if n < 0x10000 then unit b n
    else unit (unit b (0xD800 + (n - 0x10000) / 1024)) (0xDC00 + (n - 0x10000) % 1024)) .empty

def ntPasswordHash (password : String) : ByteArray := md4 (utf16le password)

/-- User name with any `DOMAIN\` prefix removed (RFC 2759 §4). -/
def stripDomain (user : String) : String :=
  match (user.splitOn "\\").getLast? with
  | some u => u
  | none => user

def challengeHash (peerChallenge authChallenge : ByteArray) (user : String) : ByteArray :=
  (sha1 (peerChallenge ++ authChallenge ++ (stripDomain user).toUTF8)).extract 0 8

def challengeResponse (challenge pwHash : ByteArray) : ByteArray :=
  let z := pwHash ++ ba [0,0,0,0,0]
  desEncrypt (expandKey7 (z.extract 0 7)) challenge ++
  desEncrypt (expandKey7 (z.extract 7 14)) challenge ++
  desEncrypt (expandKey7 (z.extract 14 21)) challenge

def generateNTResponse (authChallenge peerChallenge : ByteArray) (user : String)
    (pwHash : ByteArray) : ByteArray :=
  challengeResponse (challengeHash peerChallenge authChallenge user) pwHash

private def magic1 : ByteArray := "Magic server to client signing constant".toUTF8
private def magic2 : ByteArray := "Pad to make it do more than one iteration".toUTF8

/-- The "S=..." authenticator response that proves the server knows the password. -/
def authenticatorResponse (pwHash ntResponse peerChallenge authChallenge : ByteArray)
    (user : String) : String :=
  let hh := md4 pwHash
  let d := sha1 (hh ++ ntResponse ++ magic1)
  let c := challengeHash peerChallenge authChallenge user
  "S=" ++ toHex (sha1 (d ++ c ++ magic2))

/-- Constant-time comparison so the check doesn't leak timing information. -/
def ctEq (a b : ByteArray) : Bool :=
  a.size == b.size && (List.range a.size).foldl (fun acc i => acc ||| (a.get! i ^^^ b.get! i)) 0 == 0

end L2TPD.Crypto
