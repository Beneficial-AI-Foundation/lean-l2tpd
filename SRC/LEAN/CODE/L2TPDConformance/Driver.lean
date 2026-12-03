/-
Conformance driver for the crypto in SRC/LEAN/CODE/L2TPD/Crypto. Not shipped, not a proof.
Reads one case per line from stdin:   <id> TAB <fn> TAB <arg> ...
(byte arguments in hex; string arguments as hex of their UTF-8 bytes)
and prints:                          <id> TAB <result>
Run:  lake env lean --run SRC/LEAN/CODE/L2TPDConformance/Driver.lean < cases.tsv
-/
import L2TPD
open L2TPD L2TPD.Crypto

def hexVal (c : Char) : Nat :=
  if c.isDigit then c.toNat - 48 else if c.isLower then c.toNat - 87 else c.toNat - 55

def unhex (s : String) : ByteArray :=
  let rec go : List Char → List Nat
    | a :: b :: rest => (hexVal a * 16 + hexVal b) :: go rest
    | _ => []
  ba (go s.toList)

def str (s : String) : String := (String.fromUTF8? (unhex s)).getD "<invalid utf8>"

def run1 (fn : String) (a : List String) : String :=
  match fn, a with
  | "md4", [m] => toHex (md4 (unhex m))
  | "sha1", [m] => toHex (sha1 (unhex m))
  | "des", [k, b] => toHex (desEncrypt (unhex k) (unhex b))
  | "des7", [k, b] => toHex (desEncrypt (expandKey7 (unhex k)) (unhex b))
  | "nthash", [p] => toHex (ntPasswordHash (str p))
  | "chalhash", [pc, ac, u] => toHex (challengeHash (unhex pc) (unhex ac) (str u))
  | "chalresp", [c, h] => toHex (challengeResponse (unhex c) (unhex h))
  | "ntresp", [ac, pc, u, p] =>
    toHex (generateNTResponse (unhex ac) (unhex pc) (str u) (ntPasswordHash (str p)))
  | "authresp", [p, nt, pc, ac, u] =>
    authenticatorResponse (ntPasswordHash (str p)) (unhex nt) (unhex pc) (unhex ac) (str u)
  | _, _ => "ERROR unknown case"

partial def loop (h : IO.FS.Stream) : IO Unit := do
  let line ← h.getLine
  if line.isEmpty then return
  match (line.dropRightWhile (· == '\n')).splitOn "\t" with
  | id :: fn :: args => IO.println s!"{id}\t{run1 fn args}"
  | _ => IO.println "ERROR bad line"
  loop h

def main : IO Unit := do loop (← IO.getStdin)
