import L2TPD.Crypto.MSCHAPv2
open L2TPD L2TPD.Crypto
#eval toHex (sha1 "abc".toUTF8)
#eval toHex (md4 "abc".toUTF8)
#eval toHex (md4 "12345678901234567890123456789012345678901234567890123456789012345678901234567890".toUTF8)
-- RFC 2759 §9.2
def authC := ba [0x5B,0x5D,0x7C,0x7D,0x7B,0x3F,0x2F,0x3E,0x3C,0x2C,0x60,0x21,0x32,0x26,0x26,0x28]
def peerC := ba [0x21,0x40,0x23,0x24,0x25,0x5E,0x26,0x2A,0x28,0x29,0x5F,0x2B,0x3A,0x33,0x7C,0x7E]
#eval toHex (challengeHash peerC authC "User")
#eval toHex (ntPasswordHash "clientPass")
#eval toHex (generateNTResponse authC peerC "User" (ntPasswordHash "clientPass"))
#eval authenticatorResponse (ntPasswordHash "clientPass") (generateNTResponse authC peerC "User" (ntPasswordHash "clientPass")) peerC authC "User"
-- Characters outside the BMP must be encoded as UTF-16 surrogate pairs.
-- Reference: MD4 of "😀".encode("utf-16-le") (pycryptodome).
/-- info: "4B58A10CC20A4E7D808D218E1F80AABC" -/
#guard_msgs in #eval toHex (ntPasswordHash "😀")
-- Different passwords must not share a hash (U+F600 vs U+1F600).
/-- info: false -/
#guard_msgs in #eval toHex (ntPasswordHash "") == toHex (ntPasswordHash "😀")
