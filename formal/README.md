# Formal checks outside the shipped code

lean-l2tpd is written directly in Lean, not translated from another program,
so there is no source program to compare against. The one area with trusted
reference implementations is the crypto, and that is what the conformance
harness here checks.

## Crypto conformance (`conformance/crypto/`)

Runs the shipped functions in `SRC/LEAN/CODE/L2TPD/Crypto/` and reference implementations on
the same inputs, and compares the outputs exactly.

| Lean function | Reference |
|---|---|
| `sha1` | Python `hashlib` (OpenSSL) |
| `md4`, `desEncrypt` | `pycryptodome` 3.21.0 |
| `expandKey7` (via DES with 7-byte keys) | Samba's `str_to_key` + `pycryptodome` DES |
| `ntPasswordHash`, `challengeHash`, `challengeResponse`, `generateNTResponse`, `authenticatorResponse` | RFC 2759 §8, composed from the above; domain stripping as pppd `chap_ms.c`; passwords encoded as real UTF-16LE |

Run (needs Docker and lake):

    formal/conformance/crypto/run.sh [seed] [outdir]

The default seed is `20261130`. Logs go to `.agent-state/` (git-ignored):
`cases.tsv`, `expected.tsv`, `lean.tsv`, `divergences.tsv`.

Cases (1,405 with the default seed): every message length 0–200 for MD4 and
SHA-1 (all padding boundaries) plus random lengths up to 2,000; DES weak and
all-zero/all-one keys plus random ones; passwords and user names in ASCII,
Latin, Cyrillic, CJK, combining marks, characters outside the Basic
Multilingual Plane (emoji), empty and 256 characters long; `DOMAIN\user`
forms; the RFC 2759 §9.2 vectors.

The harness was shown to fail: changing the domain separator in
`stripDomain` in a scratch copy turned 14 `challengeHash` cases red.

### Status

All 1,405 cases agree with seed `20261130`, and all agree with seed `7`.

**Fixed divergence: passwords with emoji and other non-BMP characters.** The
first run found 99 divergences, all with one cause. `utf16le` in
`SRC/LEAN/CODE/L2TPD/Crypto/MSCHAPv2.lean` wrote each character as one 16-bit unit instead
of a UTF-16 surrogate pair. Smallest case: password `😀` (UTF-8 `f09f9880`),
reference NT hash `4B58A10CC20A4E7D808D218E1F80AABC`, Lean before the fix
`3EF50C422B03F7EC1206A3CD7061CDC0`. Effects: such a user could never sign in
from a real client, and two different passwords could share a hash (`😀` and
`\uF600`). `utf16le` now emits surrogate pairs. `SRC/LEAN/CODE/L2TPDConformance/Vectors.lean` has
regression checks for both effects, and an end-to-end sign-in with the
password `p😀ss` succeeds while `p\uF600ss` is rejected.

### What the harness cannot see

- Invalid inputs the server never passes: wrong key or block lengths for DES,
  challenges of the wrong size.
- Timing: `ctEq` (constant-time comparison) is not exercised.
- Passwords from `/etc/lean-l2tpd.conf` are parsed by `SRC/LEAN/CODE/Main.lean` first; the
  harness feeds strings straight to the crypto.
- PPP, L2TP and the server logic: there is no reference implementation to
  compare against. They are covered by `test/client.py` and the proofs.

## Layout (VeriApps store convention)

All Lean code is under `SRC/LEAN`, in three folders, each its own Lake library
(`lakefile.lean` at the repository root sets each `srcDir`):

| Folder | Library | What it holds | May import |
|---|---|---|---|
| `SRC/LEAN/CODE` | `L2TPD`, executable `lean-l2tpd` (`Main.lean`) | The server as shipped. No theorems, no `sorry`. | Core, other `CODE` modules |
| `SRC/LEAN/SPEC` | `Spec` | Statements (`*_spec`) and definitions used only to state them (`delivered`, `runPhase`). | `CODE` |
| `SRC/LEAN/PROOF` | `L2TPDProofs` | Proofs, proof-only definitions (`TunOk`, `Inv`, `Pres`) and lemmas. `Axioms.lean` prints the axioms of each proved spec. | `CODE`, `SPEC` |

`CODE` imports neither `SPEC` nor `PROOF`; `SPEC` never imports `PROOF`.

- Primary specs (no other spec's proof uses them) are in
  `SPEC/SPECS_FOR_HUMANS/<Security|Privacy|Stability|Correctness>/<Topic>.lean`,
  with a doc comment starting `PRIMARY SPEC`. Secondary specs go in
  `SPEC/SECONDARY_SPECS/` (none at present).
- Each spec is proved by one theorem in `PROOF` stated as exactly
  `theorem <name> : <name>_spec := ...`.
- `specs.csv` at the repository root is written from the `PRIMARY SPEC`
  comments by the `veriapps-specs` checker (`--write`); never edit it by hand.
- `SRC/LEAN/CODE/L2TPDConformance/` holds the crypto conformance driver and the
  RFC 2759 test vectors. They are scripts run with `lake env lean`; the
  `L2TPD` library and `Main` never import them.
- `SRC/C/shim.c` is the C shim for sockets and the TUN device, called through
  `@[extern]` declarations in `Main.lean`. It is trusted, not proved.
- Deviation: the Python test clients stay in `test/` and the Python
  conformance reference in `formal/conformance/`; they are tests, not part of
  the app.
