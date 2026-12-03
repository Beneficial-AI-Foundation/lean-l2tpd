import Lake
open Lake DSL

package «lean-l2tpd» where
  moreLinkArgs := #["-static-libgcc"]

-- Store layout (see formal/README.md): CODE is shipped, SPEC states what is
-- proved, PROOF proves it. Only CODE reaches the binary.
@[default_target] lean_lib L2TPD where
  srcDir := "SRC/LEAN/CODE"

@[default_target] lean_lib Spec where
  srcDir := "SRC/LEAN/SPEC"
  roots := #[]
  globs := #[.submodules `SPECS_FOR_HUMANS, .submodules `SECONDARY_SPECS]

@[default_target] lean_lib L2TPDProofs where
  srcDir := "SRC/LEAN/PROOF"

target shim.o pkg : System.FilePath := do
  let oFile := pkg.buildDir / "c" / "shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "SRC" / "C" / "shim.c"
  let flags := #["-I", (← getLeanIncludeDir).toString, "-fPIC", "-O2", "-fno-stack-protector"]
  buildO oFile srcJob flags

extern_lib libshim pkg := do
  let o ← shim.o.fetch
  buildStaticLib (pkg.nativeLibDir / nameToStaticLib "shim") #[o]

@[default_target] lean_exe «lean-l2tpd» where
  srcDir := "SRC/LEAN/CODE"
  root := `Main
