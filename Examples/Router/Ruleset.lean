import Router.Query
namespace Examples.Router
open _root_.Router
open Nftproof (Cidr)

/-- Entirely synthetic documentation-only topology. Never a deployment default. -/
def inputChain : Chain := {
  name := "input", hook := .input, kind := .filter, priority := 0, policy := .drop
  rules := [
    {conditions := [.ct [.established, .related]], action := .accept},
    {conditions := [.ct [.invalid]], action := .drop},
    {conditions := [.iifIndex "lo"], action := .accept},
    {conditions := [.next .v4 [1]], action := .accept},
    {conditions := [.next .v6 [58]], action := .accept},
    {conditions := [.iif ["lan0", "mgmt0"], .port .tcp false [.single 22, .single 53]], action := .accept},
    {conditions := [.iif ["lan0", "guest0", "mgmt0"], .port .udp false [.single 53]], action := .accept},
    {conditions := [.iif ["wan0"], .family .v6, .port .udp false [.single 51820]], action := .accept}
  ]
}
def forwardChain : Chain := {
  name := "forward", hook := .forward, kind := .filter, priority := 0, policy := .drop
  rules := [
    {conditions := [.tcpFlags 6 2], action := .mss 1420},
    {conditions := [.oif ["lan0", "guest0", "mgmt0"], .tcpFlags 6 2], action := .mss 1306},
    {conditions := [.iif ["lan0", "guest0", "mgmt0"], .tcpFlags 6 2], action := .mss 1306},
    {conditions := [.iif ["guest0"], .oif ["mgmt0"]], action := .drop},
    {conditions := [.ct [.established, .related]], action := .accept},
    {conditions := [.ct [.invalid]], action := .drop},
    {conditions := [.iif ["lan0", "guest0", "vpn0"], .oif ["wan0", "map0", "fixed0"]], action := .accept},
    {conditions := [.iif ["wan0"], .oif ["mgmt0"], .dst4 [{addr := 0xC633640A, len := 32}],
      .port .tcp false [.single 443]], action := .accept},
    {conditions := [.iif ["lan0"], .oif ["mgmt0"], .port .udp false [.single 69]], action := .accept}
  ]
}
def outputChain : Chain := {
  name := "output", hook := .output, kind := .filter, priority := 0, policy := .drop
  rules := [
    {conditions := [.ct [.established, .related]], action := .accept},
    {conditions := [.ct [.invalid]], action := .drop},
    {conditions := [.oifIndex "lo"], action := .accept},
    {conditions := [.next .v4 [1]], action := .accept},
    {conditions := [.next .v6 [58]], action := .accept},
    {conditions := [.oif ["wan0", "map0", "fixed0"], .port .udp false [.single 53, .single 123]], action := .accept},
    {conditions := [.oif ["wan0", "fixed0"], .port .tcp false [.single 443]], action := .accept},
    {conditions := [.oif ["lan0", "guest0", "mgmt0"], .port .udp true [.single 67], .port .udp false [.single 68]], action := .accept},
    {conditions := [.oif ["fixed0"], .port .udp false [.single 51820]], action := .accept}
  ]
}
def ruleset : Ruleset := [
  { family := .inet, name := "example_filter", chains := [inputChain, forwardChain, outputChain] },
  { family := .ip, name := "example_nat", chains := [
    {name := "prerouting", hook := .prerouting, kind := .nat, priority := -100, policy := .accept,
     rules := [
      {conditions := [.iif ["wan0"], .dst4 [{addr := 0xCB00710A, len := 32}],
        .port .tcp false [.single 443]], action := .dnat 0xC633640A (some 443)}
     ]},
    {name := "postrouting", hook := .postrouting, kind := .nat, priority := 100, policy := .accept,
     rules := [
      {conditions := [.next .v4 [1], .oif ["map0"]], action := .snat 0xCB007114 (some (.range 40000 40127))},
      {conditions := [.oif ["map0"], .src4 [{addr := 0xC0000200, len := 24}], .proto [6,17]],
        action := .snat 0xCB007114 (some (.range 40000 40127))},
      {conditions := [.oif ["fixed0"], .src4 [{addr := 0xCB00710B, len := 32}],
        .proto [6,17], .port .any true [.single 51820]], action := .accept},
      {conditions := [.oif ["wan0", "fixed0"]], action := .masquerade}
     ]}
  ] },
  {family := .ip, name := "example_mark", chains := [
    {name := "postrouting", hook := .postrouting, kind := .filter, priority := -150, policy := .accept,
      rules := [
        {conditions := [.oif ["map0"], .proto [17]], action := .mark 42},
        {conditions := [.oif ["map0"], .proto [6]], action := .mark 43},
        {conditions := [.oif ["map0"], .proto [1]], action := .mark 44}
      ]}
  ]},
  {family := .inet, name := "example_raw", helpers := [{name := "example_tftp", kind := "tftp"}], chains := [
    {name := "prerouting", hook := .prerouting, kind := .filter, priority := -300, policy := .accept,
      rules := [{conditions := [.port .udp false [.single 69]], action := .helper "example_tftp"}]}
  ]}
]
end Examples.Router
