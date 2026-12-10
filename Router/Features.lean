import Router.Codegen
namespace Router.Features
def fixture : Verified (fun _ => True) := ⟨[
  { family := .ip6, name := "nftproof_ipv6_fixture", chains := [
    { name := "forward", kind := .filter, hook := .forward, priority := 0, policy := .drop,
      rules := [
        { conditions := [
            .src6 [{addr := 0x20010DB8000000000000000000000000, len := 32}],
            .dst6 [{addr := 0x20010DB8ABCD00000000000000000001, len := 128}],
            .port .udp false [.single 53]], action := .accept }
      ] }
  ] }
], trivial⟩
end Router.Features
