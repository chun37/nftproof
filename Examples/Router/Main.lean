import Examples.Router.Proofs
import Router.Codegen
def main : IO UInt32 := do
  match Router.Codegen.render Examples.Router.verified with
  | .ok text => IO.print text; return 0
  | .error e => IO.eprintln e; return 1
