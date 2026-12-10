import Site.Proofs
import Site.Ifaces
import Nftproof.Codegen.Nft

def main : IO UInt32 := do
  let cfg : Nftproof.Codegen.Ifaces := ⟨Site.wan, Site.lan, Site.guest, Site.mgmt⟩
  match Nftproof.Codegen.renderVerified cfg Site.verified with
  | .error e => IO.eprintln e; return 1
  | .ok text => IO.print text; return 0
