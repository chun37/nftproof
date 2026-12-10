#!/usr/bin/env python3
"""Isolated kernel checks and deterministic raw-packet differential tests.
Never run nft writes until a distinct network namespace has been verified.
"""
from pathlib import Path
import ipaddress
from functools import lru_cache
import json
import os
import random
import socket
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
parent = os.environ.get("NFTPROOF_PARENT_NETNS")
current = os.readlink("/proc/self/ns/net")
if not parent or current == parent:
    raise SystemExit("Refusing nft writes: launch from check.sh in a NEW network namespace")


def run(*args, **kwargs):
    return subprocess.run(args, text=True, check=True, capture_output=True, **kwargs).stdout


def nft(text):
    return run("nft", "-f", "-", input=text)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    n = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return (~n) & 65535


@lru_cache(maxsize=None)
def mac(name):
    address = json.loads(run("ip", "-j", "link", "show", "dev", name))[0]["address"]
    return bytes.fromhex(address.replace(":", ""))


# Syntax checking and actual load/reload happen only in this disposable netns.
for filename in ["main.nft", "evidence/features.nft"]:
    run("nft", "-c", "-f", str(ROOT / filename))
    run("nft", "-f", str(ROOT / filename))
    run("nft", "-f", str(ROOT / filename))
    print(f"PASS: {filename} check/load/reload", flush=True)
run("nft", "-f", str(ROOT / "main.nft"))
run("ip", "link", "set", "lo", "up")
run("ip", "addr", "add", "192.0.2.1/32", "dev", "lo")
ifaces = {1: "wan0", 2: "lan0", 3: "guest0", 4: "mgmt0", 5: "extra0"}
for i, name in ifaces.items():
    peer = f"tx{i}"
    run("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
    for dev in (name, peer):
        run("ip", "link", "set", dev, "up")
    run("ip", "addr", "add", f"198.51.100.{4*i+1}/30", "dev", name)
    run("ip", "neigh", "replace", f"198.51.100.{4*i+2}", "lladdr", mac(peer).hex(":"), "nud", "permanent", "dev", name)

Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
# Global forwarding changes per-interface defaults: configure filtering afterwards.
for path in Path("/proc/sys/net/ipv4/conf").glob("*/rp_filter"):
    path.write_text("0")
for i in ifaces:
    Path(f"/proc/sys/net/ipv4/conf/tx{i}/forwarding").write_text("0")
nft('''table inet observe {
  chain ingress {
    type filter hook prerouting priority -310; policy accept;
    iifname { "wan0", "lan0", "guest0", "mgmt0", "extra0" } ip saddr { 198.18.0.1, 198.51.100.1, 203.0.113.1 } counter
  }
  chain raw {
    type filter hook prerouting priority -300; policy accept;
    ip id 32768-65535 notrack
  }
  chain input {
    type filter hook input priority 10; policy accept;
    ip saddr { 198.18.0.1, 198.51.100.1, 203.0.113.1 } counter
  }
  chain forward {
    type filter hook forward priority 10; policy accept;
    ip saddr { 198.18.0.1, 198.51.100.1, 203.0.113.1 } counter
  }
}
''')


def counts():
    doc = json.loads(run("nft", "-j", "list", "table", "inet", "observe"))
    result = {"ingress": 0, "input": 0, "forward": 0}
    for item in doc["nftables"]:
        rule = item.get("rule", {})
        for expr in rule.get("expr", []):
            if "counter" in expr:
                result[rule["chain"]] += expr["counter"]["packets"]
    return result


# (hook, iif, oif, protocol, saddr, daddr, dport-or-65536, ct-state)
def case(hook, i, o, proto, port, state, source="198.18.0.1"):
    return [hook, i, o, proto, int(ipaddress.IPv4Address(source)),
            int(ipaddress.IPv4Address("192.0.2.1" if hook == 0 else f"198.51.100.{4*o+2}")),
            port if proto in (6, 17) else 65536, state]


vectors = []
for i in ifaces:
    for proto in (1, 6, 17, 253):
        for state in (0, 4):
            for port in (22, 53, 443, 65535):
                vectors.append(case(0, i, 0, proto, port, state))
for i in ifaces:
    for o in ifaces:
        if i == o:
            continue  # avoid same-link ICMP redirects in this harness
        for proto in (1, 6, 17, 253):
            for state in (0, 4):
                vectors.append(case(1, i, o, proto, 53, state))
for src in ("198.51.100.1", "203.0.113.1"):
    for state in (0, 4):
        vectors.append(case(0, 4, 0, 6, 22, state, src))
rng = random.Random(20261210)
for _ in range(200):
    hook = rng.randrange(2)
    i = rng.choice(list(ifaces))
    o = rng.choice([n for n in ifaces if n != i]) if hook else 0
    vectors.append(case(hook, i, o, rng.choice([1, 6, 17, 253]),
                        rng.choice([0, 22, 53, 80, 443, 1024, 65535]), rng.choice([0, 4]),
                        rng.choice(["198.18.0.1", "198.51.100.1", "203.0.113.1"])))
text = "".join(" ".join(map(str, row)) + "\n" for row in vectors)
expected = run("lake", "env", "lean", "--run", "Test/Oracle.lean", input=text).splitlines()
assert len(expected) == len(vectors), expected
sockets = {}
for i in ifaces:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((f"tx{i}", 0))
    sockets[i] = sock


def frame(v, index):
    _, i, _, proto, src, dst, port, state = v
    src_bytes, dst_bytes = struct.pack("!I", src), struct.pack("!I", dst)
    sport = 20000 + index
    if proto == 17:
        payload = struct.pack("!HHHH", sport, port, 12, 0) + b"test"
    elif proto == 6:
        tcp = struct.pack("!HHIIBBHHH", sport, port, index + 1, 0, 0x50, 0x02, 8192, 0, 0)
        pseudo = src_bytes + dst_bytes + struct.pack("!BBH", 0, 6, len(tcp))
        payload = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    elif proto == 1:
        icmp = struct.pack("!BBHHH", 8, 0, 0, sport, 1) + b"test"
        payload = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    else:
        payload = b"unknown-protocol"
    ident = index + 1 + (32768 if state == 4 else 0)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0, 64, proto, 0, src_bytes, dst_bytes)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return mac(ifaces[i]) + mac(f"tx{i}") + b"\x08\x00" + header + payload


results = []
for index, (v, verdict) in enumerate(zip(vectors, expected)):
    before = counts()
    sockets[v[1]].send(frame(v, index))
    deadline = time.monotonic() + 1
    while True:
        time.sleep(0.002)
        after = counts()
        if after["ingress"] > before["ingress"] or time.monotonic() >= deadline:
            break
    assert after["ingress"] == before["ingress"] + 1, (index, "packet not received", before, after)
    # Kernel counters are synchronous with traversal; a further poll avoids an ingress-only sample.
    time.sleep(0.002)
    after = counts()
    delta = after["input" if v[0] == 0 else "forward"] - before["input" if v[0] == 0 else "forward"]
    actual = "accept" if delta == 1 else "drop"
    assert delta in (0, 1) and actual == verdict, (index, v, verdict, delta, before, after)
    results.append({"packet": v, "expected": verdict, "actual": actual})
for sock in sockets.values():
    sock.close()
(ROOT / "evidence/differential.json").write_text(json.dumps({
    "seed": 20261210, "namespace": current, "parent_namespace": parent,
    "count": len(results), "states": ["new", "untracked"], "results": results}, indent=2) + "\n")
print(f"PASS: {len(results)} kernel/model packets, input+forward, seed=20261210, zero mismatches")
