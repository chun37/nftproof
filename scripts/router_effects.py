#!/usr/bin/env python3
"""Capture real egress packets after the complete generated ruleset.
Exercises DNAT, SNAT/masquerade, MAP-E allocation, marks, and TCP MSS.
"""
from pathlib import Path
from functools import lru_cache
import ipaddress
import argparse
import re
import json
import os
import socket
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument("--reference", action="store_true", help="load the checked-in synthetic golden fixture")
args = parser.parse_args()
parent = os.environ.get("NFTPROOF_PARENT_NETNS")
if not parent or os.readlink("/proc/self/ns/net") == parent:
    raise SystemExit("Refusing nft writes outside a fresh network namespace")


def run(*args, **kwargs):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    if p.returncode:
        raise RuntimeError(f"{args}: {p.stderr}")
    return p.stdout


@lru_cache(None)
def mac(dev):
    return bytes.fromhex(json.loads(run("ip", "-j", "link", "show", "dev", dev))[0]["address"].replace(":", ""))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    n = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return ~n & 65535


config = {
    "wan0": ("203.0.113.10/32", ["203.0.113.200"]),
    "map0": ("203.0.113.20/32", ["203.0.113.201"]),
    "fixed0": ("203.0.113.11/32", ["203.0.113.202"]),
    "lan0": ("192.0.2.1/26", ["192.0.2.2"]),
    "guest0": ("192.0.2.65/26", ["192.0.2.66"]),
    "mgmt0": ("198.51.100.1/24", ["198.51.100.10"]),
    "vpn0": ("192.0.2.129/26", ["192.0.2.130"]),
}
run("nft", "-f", str(ROOT / ("test/golden/router.nft" if args.reference else "router.nft")))
run("ip", "link", "set", "lo", "up")
peers, listeners, senders = {}, {}, {}
for i, (dev, (address, destinations)) in enumerate(config.items(), 1):
    peer = f"p{i}"
    peers[dev] = peer
    run("ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
    for name in (dev, peer):
        run("ip", "link", "set", name, "up")
    run("ip", "addr", "add", address, "dev", dev)
    for dst in destinations:
        run("ip", "route", "replace", dst + "/32", "dev", dev)
        run("ip", "neigh", "replace", dst, "lladdr", mac(peer).hex(":"), "nud", "permanent", "dev", dev)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((peer, 0))
    sock.settimeout(0.4)
    listeners[dev] = sock
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sender.bind((peer, 0))
    senders[dev] = sender
Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
for p in Path("/proc/sys/net/ipv4/conf").glob("*/rp_filter"):
    p.write_text("0")
sink = ', '.join('"' + p + '"' for p in peers.values())
run("nft", "-f", "-", input='''table inet observe {
 chain sink { type filter hook prerouting priority -320; policy accept;
 iifname { PEERS } drop
 }
 chain before { type filter hook prerouting priority -310; policy accept;
 meta nfproto ipv4 counter comment "ingress"
 }
 chain effects { type filter hook postrouting priority 200; policy accept;
 meta mark 43 counter comment "mark43"
 meta mark 42 counter comment "mark42"
 meta mark 44 counter comment "mark44"
 udp dport 69 ct helper "tftp" counter comment "tftp"
 }
}'''.replace("PEERS", sink))


def counters():
    result = {"ingress": 0, "mark43": 0, "mark42": 0, "mark44": 0, "tftp": 0}
    for item in json.loads(run("nft", "-j", "list", "table", "inet", "observe"))["nftables"]:
        r = item.get("rule", {})
        for e in r.get("expr", []):
            if "counter" in e:
                result[r["comment"]] += e["counter"]["packets"]
    return result


cases = []

def add(name, iif, oif, source, destination, proto, dport, **kwargs):
    cases.append(dict(name=name, iif=iif, oif=oif, src=source, dst=destination,
                      proto=proto, dport=dport, sport=20000 + len(cases), mss=1460,
                      expected_dst=destination, expected_dport=dport, **kwargs))


add("bounded UDP SNAT", "lan0", "map0", "192.0.2.2", "203.0.113.201", 17, 53,
    expected_src="203.0.113.20", port_range=True, mark=42)
add("bounded TCP SNAT + input MSS", "lan0", "map0", "192.0.2.2", "203.0.113.201", 6, 443,
    expected_src="203.0.113.20", port_range=True, mark=43, expected_mss=1306)
add("ICMP identifier range", "lan0", "map0", "192.0.2.2", "203.0.113.201", 1, 0,
    expected_src="203.0.113.20", port_range=True, mark=44)
add("guest source translation", "guest0", "map0", "192.0.2.66", "203.0.113.201", 17, 53,
    expected_src="203.0.113.20", port_range=True, mark=42)
add("nontrunk MSS", "vpn0", "map0", "192.0.2.130", "203.0.113.201", 6, 443,
    expected_src="203.0.113.20", port_range=True, mark=43, expected_mss=1420)
add("fixed masquerade", "lan0", "fixed0", "192.0.2.2", "203.0.113.202", 6, 443,
    expected_src="203.0.113.11", expected_mss=1306)
add("fixed source port preserved", None, "fixed0", "203.0.113.11", "203.0.113.202", 17, 51820,
    expected_src="203.0.113.11", fixed_sport=51820)
add("WAN masquerade", "lan0", "wan0", "192.0.2.2", "203.0.113.200", 6, 443,
    expected_src="203.0.113.10", expected_mss=1306)
add("HTTPS DNAT", "wan0", "mgmt0", "203.0.113.150", "203.0.113.10", 6, 443,
    translated_dst="198.51.100.10", expected_src="203.0.113.150", expected_mss=1306)
add("TFTP request", "lan0", "mgmt0", "192.0.2.2", "198.51.100.10", 17, 69,
    expected_src="192.0.2.2")
add("small MSS stays small", "lan0", "map0", "192.0.2.2", "203.0.113.201", 6, 443,
    expected_src="203.0.113.20", port_range=True, mark=43, expected_mss=1200, initial_mss=1200)
add("absent MSS", "lan0", "map0", "192.0.2.2", "203.0.113.201", 6, 443,
    expected_src="203.0.113.20", port_range=True, mark=43, no_mss=True, expected_mss=None)
add("SSH stays closed", "wan0", "mgmt0", "203.0.113.150", "203.0.113.10", 6, 22, blocked=True)
add("guest isolation", "guest0", "mgmt0", "192.0.2.66", "198.51.100.10", 6, 443, blocked=True)


def packet(v, ident):
    src, dst = ipaddress.ip_address(v["src"]).packed, ipaddress.ip_address(v["dst"]).packed
    proto = v["proto"]
    sport = v.get("fixed_sport", v["sport"])
    if proto == 17:
        application = b"\0\1probe.bin\0octet\0" if v["dport"] == 69 else b"test"
        body = struct.pack("!HHHH", sport, v["dport"], 8 + len(application), 0) + application
    elif proto == 6:
        options = b"" if v.get("no_mss") else struct.pack("!BBH", 2, 4, v.get("initial_mss", 1460))
        body = struct.pack("!HHIIBBHHH", sport, v["dport"], ident, 0, ((20 + len(options)) // 4) << 4, 2, 8192, 0, 0) + options
    else:
        body = struct.pack("!BBHHH", 8, 0, 0, sport, 1) + b"test"
    if proto in (6, 17):
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(body))
        offset = 16 if proto == 6 else 6
        body = body[:offset] + struct.pack("!H", checksum(pseudo + body) or 65535) + body[offset + 2:]
    else:
        body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, 0, 64, proto, 0, src, dst)
    return h[:10] + struct.pack("!H", checksum(h)) + h[12:] + body


def decode(frame, ident):
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    p = frame[14:]
    if int.from_bytes(p[4:6], "big") != ident:
        return None
    offset = (p[0] & 15) * 4
    b, proto = p[offset:], p[9]
    result = {"src": str(ipaddress.ip_address(p[12:16])), "dst": str(ipaddress.ip_address(p[16:20])),
              "sport": int.from_bytes(b[:2] if proto in (6, 17) else b[4:6], "big"),
              "dport": int.from_bytes(b[2:4], "big") if proto in (6, 17) else 0, "mss": None}
    if proto == 6:
        end, pos = (b[12] >> 4) * 4, 20
        while pos < end:
            kind = b[pos]
            if kind == 0:
                break
            if kind == 1:
                pos += 1
                continue
            length = b[pos + 1]
            if kind == 2 and length == 4:
                result["mss"] = int.from_bytes(b[pos + 2:pos + 4], "big")
            if length < 2:
                raise AssertionError("bad TCP option")
            pos += length
    return result


results = []
for i, v in enumerate(cases, 1):
    before = counters()
    data = packet(v, i)
    if v["iif"] is None:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, v["oif"].encode() + b"\0")
        s.sendto(data, (v["dst"], 0))
        s.close()
    else:
        name = v["iif"]
        senders[name].send(mac(name) + mac(peers[name]) + b"\x08\x00" + data)
    observed = None
    deadline = time.monotonic() + 0.6
    while time.monotonic() < deadline:
        try:
            observed = decode(listeners[v["oif"]].recv(65535), i)
            if observed:
                break
        except socket.timeout:
            continue
    after = counters()
    if v.get("blocked"):
        assert after["ingress"] == before["ingress"] + 1 and observed is None, (v, observed, before, after)
    else:
        assert observed is not None, ("packet did not egress", v, before, after)
        assert observed["src"] == v["expected_src"], (v, observed)
        assert observed["dst"] == v.get("translated_dst", v["expected_dst"]), (v, observed)
        assert observed["dport"] == v["expected_dport"], (v, observed)
        if v.get("port_range"):
            assert 40000 <= observed["sport"] <= 40127, (v, observed)
        else:
            assert observed["sport"] == v.get("fixed_sport", v["sport"]), (v, observed)
        if v["proto"] == 6:
            assert observed["mss"] == v.get("expected_mss"), (v, observed)
        if v.get("mark"):
            key = "mark" + str(v["mark"])
            assert after[key] == before[key] + 1, (v, before, after)
    result = {"case": v["name"], "observed": observed}
    if v["name"] == "TFTP request":
        result["helper_match_observed"] = after["tftp"] - before["tftp"] == 1
    results.append(result)
    print("PASS:", v["name"], json.dumps(result), flush=True)
suffix = "-reference" if args.reference else ""
(ROOT / f"evidence/router-effects{suffix}.json").write_text(json.dumps(results, indent=2) + "\n")
print(f"PASS: {len(results)} synthetic NAT/MSS/mark integration fixtures; helper observation is not a success assertion")
