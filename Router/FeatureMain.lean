import Router.Features
def main : IO UInt32 := do
  match Router.Codegen.render Router.Features.fixture with
  | .ok text => IO.print text; return 0
  | .error e => IO.eprintln e; return 1
