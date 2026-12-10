import Lake
open Lake DSL
package nftproof where
  moreLeanArgs := #["-DwarningAsError=true"]
lean_lib Nftproof
lean_lib Router
lean_lib Site
lean_lib Examples
lean_lib Test
@[default_target]
lean_exe nftgen where
  root := `Main
lean_exe modeltests where
  root := `Test.Main
@[default_target]
lean_exe routergen where
  root := `Examples.Router.Main
