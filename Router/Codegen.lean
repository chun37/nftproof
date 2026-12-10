import Router.Model
namespace Router.Codegen
open Nftproof (Cidr CtState PortMatch Verdict)

private def list (xs : List String) : String :=
  match xs with
  | [x] => x
  | _ => "{ " ++ String.intercalate ", " xs ++ " }"
private def quoted (s : String) : String := "\"" ++ s ++ "\""
private def v4 (a : BitVec 32) : String :=
  let n := a.toNat
  String.intercalate "." ([n / 16777216, n / 65536 % 256, n / 256 % 256, n % 256].map toString)
-- IPv6 groups use fixed-width hexadecimal, not decimal.
private def hexGroup (n : Nat) : String :=
  let digits := "0123456789abcdef".toList.toArray
  String.mk ((List.range 4).map fun i => digits[(n / 16^(3-i)) % 16]!)
private def addr6 (a : BitVec 128) : String :=
  String.intercalate ":" ((List.range 8).map fun i => hexGroup (a.toNat / 2^(16*(7-i)) % 65536))
private def cidr (c : Cidr) : String := s!"{v4 c.network}/{c.len.val}"
private def cidr6 (c : Cidr6) : String := s!"{addr6 c.network}/{c.len.val}"
private def port : PortMatch → String
  | .single p => toString p.toNat
  | .range lo hi => s!"{lo.toNat}-{hi.toNat}"
private def state : CtState → String
  | .new => "new" | .established => "established" | .related => "related"
  | .invalid => "invalid" | .untracked => "untracked"
private def ip : IP → String
  | .v4 => "ipv4" | .v6 => "ipv6"
private def verdict : Verdict → String
  | .accept => "accept" | .drop => "drop"

private def condition : Condition → String
  | .iif ns => "iifname " ++ list (ns.map quoted)
  | .oif ns => "oifname " ++ list (ns.map quoted)
  | .iifIndex n => "iif " ++ quoted n
  | .oifIndex n => "oif " ++ quoted n
  | .family f => "meta nfproto " ++ ip f
  | .proto ns => "meta l4proto " ++ list (ns.map (fun n => toString n.toNat))
  | .next f ns => (if f == .v4 then "ip protocol " else "ip6 nexthdr ") ++ list (ns.map (fun n => toString n.toNat))
  | .src4 ns => "ip saddr " ++ list (ns.map cidr)
  | .dst4 ns => "ip daddr " ++ list (ns.map cidr)
  | .src6 ns => "ip6 saddr " ++ list (ns.map cidr6)
  | .dst6 ns => "ip6 daddr " ++ list (ns.map cidr6)
  | .port kind source ps =>
      let field := if source then "sport " else "dport "
      (match kind with
       | .tcp => "tcp " | .udp => "udp "
       | .any => "meta l4proto { 6, 17 } th ") ++ field ++ list (ps.map port)
  | .ct ns => "ct state " ++ list (ns.map state)
  | .tcpFlags mask value => s!"tcp flags & {mask.toNat} == {value.toNat}"

private def action : Action → String
  | .accept => "accept" | .drop => "drop"
  | .snat addr ports => "snat to " ++ v4 addr ++ (ports.map (fun p => ":" ++ port p)).getD ""
  | .dnat addr p => "dnat to " ++ v4 addr ++ (p.map (fun n => ":" ++ toString n.toNat)).getD ""
  | .masquerade => "masquerade"
  | .mark n => s!"meta mark set {n.toNat}"
  | .mss n => s!"tcp option maxseg size set {n.toNat}"
  | .helper name => "ct helper set " ++ quoted name

private def family : Family → String
  | .ip => "ip" | .ip6 => "ip6" | .inet => "inet"
private def hook : Hook → String
  | .prerouting => "prerouting" | .input => "input" | .forward => "forward"
  | .output => "output" | .postrouting => "postrouting"
private def kind : ChainType → String
  | .filter => "filter" | .nat => "nat"

private def safe (max : Nat) (s : String) : Bool :=
  !s.isEmpty && s.length ≤ max &&
    s.toList.all (fun c => c.toNat < 128 && (c.isAlphanum || c == '_' || c == '-' || c == '.'))
private def nonempty (xs : List α) : Bool := !xs.isEmpty
private def validPorts (ps : List PortMatch) : Bool := nonempty ps && ps.all (fun p =>
  match p with
  | .single _ => true
  | .range lo hi => decide (lo.toNat ≤ hi.toNat))
private def validCondition : Condition → Bool
  | .iif ns | .oif ns => nonempty ns && ns.all (safe 15)
  | .iifIndex n | .oifIndex n => safe 15 n
  | .family _ | .tcpFlags .. => true
  | .proto ns | .next _ ns => nonempty ns
  | .src4 ns | .dst4 ns => nonempty ns
  | .src6 ns | .dst6 ns => nonempty ns
  | .port _ _ ps => validPorts ps
  | .ct ns => nonempty ns

private def validAction (t : Table) (c : Chain) (a : Action) : Bool :=
  match a with
  | .snat _ ports => t.family == .ip && c.kind == .nat && c.hook == .postrouting &&
      (ports.map (fun p => validPorts [p])).getD true
  | .dnat .. => t.family == .ip && c.kind == .nat && c.hook == .prerouting
  | .masquerade => t.family == .ip && c.kind == .nat && c.hook == .postrouting
  | .helper n => c.kind == .filter && c.hook == .prerouting && c.priority < -200 &&
      t.helpers.any (fun h => h.name == n && h.kind == "tftp")
  | .mss _ | .mark _ => c.kind == .filter
  | _ => true

private def renderChain (t : Table) (c : Chain) : Except String String := do
  unless safe 64 c.name do throw "unsafe chain name"
  for r in c.rules do
    unless r.conditions.all validCondition && validAction t c r.action do
      throw s!"unsupported or invalid rule in {t.name}/{c.name}"
    -- MSS effects must explicitly require TCP; otherwise model and kernel could diverge.
    if let .mss _ := r.action then
      unless r.conditions.any (fun x => match x with | .tcpFlags .. => true | _ => false) do
        throw "MSS assignment requires TCP flags condition"
    if let .helper _ := r.action then
      unless r.conditions.any (fun x => match x with | .port .udp _ _ => true | _ => false) do
        throw "TFTP helper requires UDP condition"
  let header := "  chain " ++ c.name ++ " {\n    type " ++ kind c.kind ++ " hook " ++ hook c.hook ++
    " priority " ++ toString c.priority ++ "; policy " ++ verdict c.policy ++ ";\n"
  let rs := c.rules.map (fun r => "    " ++ String.intercalate " " (r.conditions.map condition ++ [action r.action]) ++ "\n")
  return header ++ String.join rs ++ "  }\n"

/-- No raw nft fragments or unchecked expressions are accepted. -/
def render (v : Verified P) : Except String String := do
  let mut seen : List String := []
  let mut text := "# Generated by nftproof Router. REVIEW ONLY; not automatically installed.\n"
  for t in v.ruleset do
    unless safe 64 t.name do throw "unsafe table name"
    let key := family t.family ++ " " ++ t.name
    if seen.contains key then throw "duplicate table"
    seen := key :: seen
    unless (t.chains.map (·.name)).eraseDups.length == t.chains.length do throw "duplicate chain"
    unless (t.helpers.map (·.name)).eraseDups.length == t.helpers.length do throw "duplicate helper"
    text := text ++ "destroy table " ++ key ++ "\ntable " ++ key ++ " {\n"
    for h in t.helpers do
      unless safe 64 h.name && h.kind == "tftp" do throw "unsupported helper"
      text := text ++ "  ct helper " ++ h.name ++ " {\n    type \"tftp\" protocol udp\n  }\n"
    for c in t.chains do
      text := text ++ (← renderChain t c)
    text := text ++ "}\n"
  return text
end Router.Codegen
