import Lake
open Lake DSL

package «lean-l2tpd» where
  moreLinkArgs := #["-static-libgcc"]

@[default_target] lean_lib L2TPD

target shim.o pkg : System.FilePath := do
  let oFile := pkg.buildDir / "c" / "shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "c" / "shim.c"
  let flags := #["-I", (← getLeanIncludeDir).toString, "-fPIC", "-O2", "-fno-stack-protector"]
  buildO oFile srcJob flags

extern_lib libshim pkg := do
  let o ← shim.o.fetch
  buildStaticLib (pkg.nativeLibDir / nameToStaticLib "shim") #[o]

@[default_target] lean_exe «lean-l2tpd» where
  root := `Main
