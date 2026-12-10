import Site.Ruleset
open Nftproof
private def iface : Nat → Iface
  | 1 => .wan | 2 => .lan | 3 => .guest | 4 => .mgmt | _ => .other
private def proto : Nat → Proto
  | 6 => .tcp | 17 => .udp | 1 => .icmp | _ => .other
private def ct : Nat → CtState
  | 0 => .new | 1 => .established | 2 => .related | 3 => .invalid | _ => .untracked
private def evaluate (line : String) : Except String String := do
  let nums ← (line.trim.splitOn " ").mapM (fun s =>
    match s.toNat? with
    | some n => .ok n
    | none => .error s!"invalid number: {s}")
  match nums with
  | [hook, i, o, pr, src, dst, port, state] =>
    let p : Packet := {
      iif := iface i
      oif := (if o == 0 then none else some (iface o))
      proto := proto pr
      saddr := BitVec.ofNat 32 src
      daddr := BitVec.ofNat 32 dst
      dport := (if port == 65536 then none else some (BitVec.ofNat 16 port))
      ct := ct state
    }
    let c := if hook == 0 then Site.ruleset.input else Site.ruleset.forward
    return if c.eval p == .accept then "accept" else "drop"
  | _ => .error "expected 8 numeric fields"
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
