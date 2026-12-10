#!/usr/bin/env python3
"""IPv4/IPv6 input/forward/output differential test against the Lean oracle.
Filters are isolated from NAT here; full NAT/effect fixtures are a separate test.
Actual conntrack state is observed, not guessed from a randomly chosen label.
"""
from pathlib import Path
from functools import lru_cache
import errno
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
parent = os.environ.get("NFTPROOF_PARENT_NETNS")
if not parent or os.readlink("/proc/self/ns/net") == parent:
    raise SystemExit("Refusing nft writes outside a fresh network namespace")


def run(*args, **kwargs):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    if p.returncode:
        raise RuntimeError(f"{args}: {p.stderr}")
    return p.stdout


def nft(s):
    run("nft", "-f", "-", input=s)


@lru_cache(None)
def mac(dev):
    return bytes.fromhex(json.loads(run("ip", "-j", "link", "show", "dev", dev))[0]["address"].replace(":", ""))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return ~value & 65535


names = ["wan0", "lan0", "guest0", "mgmt0", "map0", "fixed0", "vpn0", "other0"]
index_of = {name: i for i, name in enumerate(names, 1)}
run("nft", "-f", str(ROOT / "router.nft"))
# Isolate the filter's packet domain (NAT-translated input view is tested separately).
for family, table in [("ip", "example_nat"), ("ip", "example_mark"), ("inet", "example_raw")]:
    run("nft", "delete", "table", family, table)
run("ip", "link", "set", "lo", "up")
run("ip", "addr", "add", "192.0.2.1/32", "dev", "lo")
run("ip", "-6", "addr", "add", "2001:db8::1/128", "dev", "lo", "nodad")
for name, i in index_of.items():
    peer = f"p{i}"
    run("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
    for dev in (name, peer):
        run("ip", "link", "set", dev, "up")
        Path(f"/proc/sys/net/ipv6/conf/{dev}/accept_dad").write_text("0")
        Path(f"/proc/sys/net/ipv6/conf/{dev}/autoconf").write_text("0")
    run("ip", "addr", "add", f"203.0.113.{4*i+1}/30", "dev", name)
    run("ip", "-6", "addr", "add", f"2001:db8:{i}::1/64", "dev", name, "nodad")
    run("ip", "neigh", "replace", f"203.0.113.{4*i+2}", "lladdr", mac(peer).hex(":"), "nud", "permanent", "dev", name)
    run("ip", "-6", "neigh", "replace", f"2001:db8:{i}::2", "lladdr", mac(peer).hex(":"), "nud", "permanent", "dev", name)
Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
for path in Path("/proc/sys/net/ipv4/conf").glob("*/rp_filter"):
    path.write_text("0")
for i in index_of.values():
    Path(f"/proc/sys/net/ipv4/conf/p{i}/forwarding").write_text("0")
    Path(f"/proc/sys/net/ipv6/conf/p{i}/forwarding").write_text("0")

special_dsts = {"mgmt0": ["198.51.100.10"]}
for name, addrs in special_dsts.items():
    for addr in addrs:
        run("ip", "route", "add", addr + "/32", "dev", name)
        run("ip", "neigh", "replace", addr, "lladdr", mac(f"p{index_of[name]}").hex(":"), "nud", "permanent", "dev", name)
src4 = ["203.0.113.150", "192.0.2.200", "198.51.100.200", "192.0.2.1"]
src6 = "2001:db8:ffff::2"
map_index = index_of["map0"]
src4.append(f"203.0.113.{4*map_index+2}")
source_rules = ["ip saddr { " + ", ".join(src4) + " }",
                "ip6 saddr { " + ", ".join([src6, "2001:db8::1", f"2001:db8:{map_index}::2"]) + " }"]
states = ["new", "established", "related", "invalid", "untracked"]
text = 'table inet observe {\n'
# Peer veth ends share this netns; discard their ingress so an accepted
# forwarded frame cannot route back through the router a second time.
text += 'chain peer_sink { type filter hook prerouting priority -320; policy accept;\n'
text += 'iifname { ' + ', '.join('"p' + str(i) + '"' for i in index_of.values()) + ' } drop\n}\n'
for hook in ("input", "forward", "output"):
    text += f'chain early_{hook} {{ type filter hook {hook} priority -5; policy accept;\n'
    for source in source_rules:
        text += f'{source} counter comment "{hook}:seen"\n'
        for state in states:
            text += f'{source} ct state {state} counter comment "{hook}:{state}"\n'
    text += '}\n'
    text += f'chain late_{hook} {{ type filter hook {hook} priority 10; policy accept;\n'
    for source in source_rules:
        text += f'{source} counter comment "{hook}:accepted"\n'
    text += '}\n'
for hook in ("prerouting", "output"):
    text += f'chain raw_{hook} {{ type filter hook {hook} priority -300; policy accept;\n'
    text += 'ip id 32768-65535 notrack\nip6 flowlabel 32768-65535 notrack\n}\n'
text += '}\n'
nft(text)


def counts():
    doc = json.loads(run("nft", "-j", "list", "table", "inet", "observe"))
    result = {}
    for obj in doc["nftables"]:
        r = obj.get("rule", {})
        for expr in r.get("expr", []):
            if "counter" in expr:
                name = r["comment"]
                result[name] = result.get(name, 0) + expr["counter"]["packets"]
    return result


def case(hook, family, name, proto=17, port=53, untracked=False, oif=None, src=None, dst=None, flags=2, extension=False):
    i = index_of[oif or name]
    return {"hook": hook, "family": family, "iif": "_" if hook == 2 else name,
            "oif": (oif or name) if hook != 0 else "_", "proto": proto,
            "next": 0 if extension else proto, "src": src or (src4[0] if family == 4 else src6),
            "dst": dst or (("192.0.2.1" if family == 4 else "2001:db8::1") if hook == 0 else
                           (f"203.0.113.{4*i+2}" if family == 4 else f"2001:db8:{i}::2")),
            "sport": None, "dport": port, "untracked": untracked, "flags": flags, "extension": extension}


vectors = []
for family in (4, 6):
    for name in names:
        for proto in (6, 17, 1 if family == 4 else 58):
            for untracked in (False, True):
                for port in (22, 53, 443, 51820):
                    vectors.append(case(0, family, name, proto, port, untracked))
rng = random.Random(20261211)
for _ in range(300):
    family, hook, name = rng.choice((4, 6)), rng.choice((1, 2)), rng.choice(names)
    other = rng.choice([n for n in names if n != name])
    proto = rng.choice((6, 17, 1 if family == 4 else 58, 4, 253))
    destination = rng.choice(special_dsts.get(other, [None])) if family == 4 and hook == 1 else None
    vectors.append(case(hook, family, name, proto, rng.choice((22, 53, 67, 68, 443, 51820)),
                        rng.choice((False, True)), oif=other if hook == 1 else None,
                        src=rng.choice(src4[:3]) if family == 4 else None, dst=destination,
                        flags=rng.choice((0, 2, 4, 16))))
# Directed cases are synthetic and independent of any deployed network.
for family in (4, 6):
    for iif, oif in [("lan0", "wan0"), ("guest0", "wan0"), ("guest0", "mgmt0"),
                     ("lan0", "map0"), ("vpn0", "wan0")]:
        vectors.append(case(1, family, iif, 17, 53, oif=oif))
    for oif, proto, port in [("wan0", 17, 53), ("map0", 17, 53), ("fixed0", 6, 443), ("mgmt0", 6, 22)]:
        vectors.append(case(2, family, oif, proto, port))
for name in ("wan0", "lan0"):
    for proto in (17, 58):
        vectors.append(case(0, 6, name, proto, 53, extension=True))

# Real bidirectional UDP state and ICMP errors referring to a tracked flow.
for family in (4, 6):
    local = "192.0.2.1" if family == 4 else "2001:db8::1"
    remote = f"203.0.113.{4*map_index+2}" if family == 4 else f"2001:db8:{map_index}::2"
    request = case(2, family, "map0", 17, 53, src=local, dst=remote)
    request["sport"] = 45000
    vectors.append(request)
    reply = case(0, family, "map0", 17, 45000, src=remote, dst=local)
    reply["sport"] = 53
    vectors.append(reply)
    vectors.append(dict(request))
    request = case(2, family, "map0", 17, 53, src=local, dst=remote)
    request["sport"] = 46000
    related_index = len(vectors)
    vectors.append(request)
    error = case(0, family, "map0", 1 if family == 4 else 58, 0, src=remote, dst=local)
    error["related_to"] = related_index
    vectors.append(error)

sockets = {}
for name, i in index_of.items():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((f"p{i}", 0))
    sockets[name] = s


def ip_packet(v, index):
    family, proto = v["family"], v["proto"]
    src, dst = ipaddress.ip_address(v["src"]).packed, ipaddress.ip_address(v["dst"]).packed
    sport = v["sport"] if v["sport"] is not None else 20000 + index
    if proto == 17:
        payload = struct.pack("!HHHH", sport, v["dport"], 12, 0) + b"test"
    elif proto == 6:
        payload = struct.pack("!HHIIBBHHH", sport, v["dport"], index + 1, 0, 0x50, v["flags"], 8192, 0, 0)
    elif proto in (1, 58):
        if "related_to" in v:
            related = v["related_to"]
            inner = ip_packet(vectors[related], related)
            payload = struct.pack("!BBHI", 3 if family == 4 else 1, 3 if family == 4 else 4, 0, 0) + inner
        else:
            payload = struct.pack("!BBHHH", 8 if proto == 1 else 128, 0, 0, sport, 1) + b"test"
    else:
        payload = b"unknown-protocol"
    if proto in (6, 17, 58):
        pseudo = src + dst + (struct.pack("!BBH", 0, proto, len(payload)) if family == 4 else struct.pack("!I3xB", len(payload), proto))
        offset = 16 if proto == 6 else 6 if proto == 17 else 2
        value = checksum(pseudo + payload)
        payload = payload[:offset] + struct.pack("!H", value or 65535) + payload[offset + 2:]
    elif proto == 1:
        payload = payload[:2] + struct.pack("!H", checksum(payload)) + payload[4:]
    ident = index + 1 + (32768 if v["untracked"] else 0)
    if family == 4:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0, src, dst)
        return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload
    if v["extension"]:
        payload = bytes([proto, 0, 1, 4, 0, 0, 0, 0]) + payload
    return struct.pack("!IHBB16s16s", 0x60000000 | ident, len(payload), v["next"], 64, src, dst) + payload


records = []
for index, v in enumerate(vectors):
    hook = ("input", "forward", "output")[v["hook"]]
    before = counts()
    packet = ip_packet(v, index)
    send_error = None
    if v["hook"] == 2:
        s = socket.socket(socket.AF_INET if v["family"] == 4 else socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, v["oif"].encode() + b"\0")
        if v["family"] == 6:
            s.setsockopt(socket.IPPROTO_IPV6, 36, 1)  # IPV6_HDRINCL
        try:
            s.sendto(packet, (v["dst"], 0))
        except OSError as e:
            if e.errno != errno.EPERM:
                raise
            send_error = e.errno  # nft drop of locally generated packets
        finally:
            s.close()
    else:
        name = v["iif"]
        ether_type = b"\x08\x00" if v["family"] == 4 else b"\x86\xdd"
        sockets[name].send(mac(name) + mac(f"p{index_of[name]}") + ether_type + packet)
    time.sleep(0.003)
    after = counts()
    delta = after[hook + ":seen"] - before[hook + ":seen"]
    assert delta == 1, (index, "not observed once", v, delta, send_error)
    observed = [state for state in states if after[hook + ":" + state] - before[hook + ":" + state] == 1]
    assert len(observed) == 1, (index, "ambiguous ct state", observed, v)
    accepted = after[hook + ":accepted"] - before[hook + ":accepted"]
    assert accepted in (0, 1), (index, accepted)
    v["ct"] = states.index(observed[0])
    records.append({"packet": v, "actual": "accept" if accepted else "drop", "state": observed[0]})

lines = []
for r in records:
    v = r["packet"]
    index = len(lines)
    ns = [v["hook"], v["family"], v["proto"], v["next"], int(ipaddress.ip_address(v["src"])),
          int(ipaddress.ip_address(v["dst"])), v["sport"] or 20000 + index, v["dport"], v["ct"],
          int(v["proto"] in (6, 17)), v["flags"]]
    lines.append(v["iif"] + " " + v["oif"] + " " + " ".join(map(str, ns)))
predictions = run("lake", "env", "lean", "--run", "Examples/Router/Oracle.lean", input="\n".join(lines) + "\n").splitlines()
assert len(predictions) == len(records)
for index, (r, expected) in enumerate(zip(records, predictions)):
    r["expected"] = expected
    assert r["actual"] == expected, (index, r)
from collections import Counter
assert set(r["state"] for r in records) == set(states), "all 5 real conntrack states must be covered"
summary = {"count": len(records), "states": dict(Counter(r["state"] for r in records)),
           "by_hook_family_verdict": {str(k): n for k, n in Counter((r["packet"]["hook"], r["packet"]["family"], r["actual"]) for r in records).items()}}
(ROOT / "evidence/router-packets.json").write_text(json.dumps({"summary": summary, "records": records}, indent=2) + "\n")
print("PASS: Router IPv4/IPv6 input/forward/output packet oracle", json.dumps(summary), flush=True)
