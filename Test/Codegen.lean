import Nftproof.Codegen.Nft
open Nftproof Nftproof.Codegen
private def fixture : VerifiedRuleset (fun _ => True) := ⟨{
  input := { policy := .accept, rules := [
    {iif := some .wan, proto := some .icmp,
      saddr := some {addr := 0xCB0071FF, len := 24},
      daddr := some {addr := 0xC0000201, len := 32}, verdict := .drop},
    {dport := some (.range 0 65535), ct := some [.invalid, .untracked], verdict := .accept},
    {proto := some .udp, dport := some (.single 0), verdict := .drop}
  ] },
  forward := { rules := [
    { iif := some .mgmt, oif := some .lan,
      saddr := some {addr := 0xFFFFFFFF, len := 0}, verdict := .accept},
    {verdict := .drop}
  ]}
}, trivial⟩
def main : IO UInt32 := do
  match renderVerified ⟨"wan0", "lan0", "guest0", "mgmt0"⟩ fixture with
  | .ok s => IO.print s; return 0
  | .error e => IO.eprintln e; return 1
