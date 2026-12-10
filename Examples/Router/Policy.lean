import Router.Query
namespace Examples.Router
open _root_.Router
def input (rs : Ruleset) : Chain := findChain rs .inet "example_filter" "input"
def forward (rs : Ruleset) : Chain := findChain rs .inet "example_filter" "forward"
def output (rs : Ruleset) : Chain := findChain rs .inet "example_filter" "output"
def EstablishedInput (rs : Ruleset) : Prop :=
  ∀ p, p.ct = .established → (input rs).eval p = .accept
def InvalidInput (rs : Ruleset) : Prop :=
  ∀ p, p.ct = .invalid → (input rs).eval p = .drop
def GuestNoSsh (rs : Ruleset) : Prop :=
  ∀ p, p.iif = "guest0" → p.ct = .new → p.l4proto = 6 → p.nextHeader = 6 →
    p.dport = 22 → (input rs).eval p = .drop
def GuestIsolation (rs : Ruleset) : Prop :=
  ∀ p, p.iif = "guest0" → p.oif = "mgmt0" → (forward rs).eval p = .drop
def LanDns (rs : Ruleset) : Prop :=
  ∀ p, p.iif = "lan0" → p.ct = .new → p.l4proto = 17 →
    p.transport = true → p.dport = 53 → (input rs).eval p = .accept
def LanInternet (rs : Ruleset) : Prop :=
  ∀ p, p.iif = "lan0" → p.oif = "wan0" → p.ct = .new →
    (forward rs).eval p = .accept
def Icmp6 (rs : Ruleset) : Prop :=
  ∀ p, p.family = .v6 → p.nextHeader = 58 → p.ct = .new → (input rs).eval p = .accept
def OutputDns (rs : Ruleset) : Prop :=
  ∀ p, p.oif = "wan0" → p.ct = .new → p.l4proto = 17 →
    p.transport = true → p.dport = 53 → (output rs).eval p = .accept
def PublicHttps (rs : Ruleset) : Prop :=
  ∀ p, p.family = .v4 → p.iif = "wan0" → p.dst4 = 0xCB00710A →
    p.l4proto = 6 → p.transport = true → p.dport = 443 →
    natEval rs "example_nat" "prerouting" p = .destination 0xC633640A (some 443)
def Policy (rs : Ruleset) : Prop :=
  EstablishedInput rs ∧ InvalidInput rs ∧ GuestNoSsh rs ∧ GuestIsolation rs ∧
  LanDns rs ∧ LanInternet rs ∧ Icmp6 rs ∧ OutputDns rs ∧ PublicHttps rs
end Examples.Router
