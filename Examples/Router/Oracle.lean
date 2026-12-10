import Examples.Router.Ruleset
import Examples.Router.Policy
namespace Examples.Router.Oracle
open _root_.Router
private def state : Nat → Nftproof.CtState
  | 0 => .new | 1 => .established | 2 => .related | 3 => .invalid | _ => .untracked
private def evaluate (line : String) : Except String String := do
  let fields := line.trim.splitOn " "
  match fields with
  | iif :: oif :: numbers =>
    let ns ← numbers.mapM (fun s => match s.toNat? with
      | some n => .ok n | none => .error s!"invalid number: {s}")
    match ns with
    | [hook, family, proto, next, src, dst, sport, dport, ct, transport, flags] =>
      let p : Packet := {
        family := if family == 4 then .v4 else .v6
        iif := if iif == "_" then "" else iif
        oif := if oif == "_" then "" else oif
        l4proto := BitVec.ofNat 8 proto
        nextHeader := BitVec.ofNat 8 next
        src4 := BitVec.ofNat 32 src
        dst4 := BitVec.ofNat 32 dst
        src6 := BitVec.ofNat 128 src
        dst6 := BitVec.ofNat 128 dst
        sport := BitVec.ofNat 16 sport
        dport := BitVec.ofNat 16 dport
        ct := state ct
        transport := transport != 0
        flags := BitVec.ofNat 8 flags
      }
      let c := if hook == 0 then input Examples.Router.ruleset else
        if hook == 1 then forward Examples.Router.ruleset else output Examples.Router.ruleset
      return if c.eval p == .accept then "accept" else "drop"
    | _ => .error "expected 11 numeric fields"
  | _ => .error "expected interface fields"
def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match evaluate line with
    | .ok result => stdout.putStrLn result
    | .error e => IO.eprintln e; return 1
  return 0
end Examples.Router.Oracle

def main : IO UInt32 := Examples.Router.Oracle.main
