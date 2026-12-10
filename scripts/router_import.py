#!/usr/bin/env python3
"""Strict, offline nft JSON -> typed Lean data. Unsupported input is an error.
The import is a review operation, NEVER a runtime parser for nftgen.
"""
from pathlib import Path
import argparse
import ipaddress
import json
import re

ROOT = Path(__file__).resolve().parent.parent
PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "ipv6-icmp": 58, "ipv4": 4, "ipencap": 4}
FLAGS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32, "ece": 64, "cwr": 128}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(x, bits=32):
    if isinstance(x, str):
        require(x in PROTOCOLS, f"unsupported protocol {x}")
        x = PROTOCOLS[x]
    require(isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2 ** bits, f"out-of-range integer {x}")
    return str(x)


def string(x):
    require(isinstance(x, str) and x and x.isascii() and all(c.isalnum() or c in "_.-" for c in x), f"unsafe name {x!r}")
    return json.dumps(x)


def array(xs):
    return "[" + ", ".join(xs) + "]"


def values(x):
    if isinstance(x, dict) and set(x) == {"set"}:
        x = x["set"]
    if not isinstance(x, list):
        x = [x]
    require(bool(x), "empty match set")
    return x


def port(x):
    if isinstance(x, dict):
        require(set(x) == {"range"} and len(x["range"]) == 2, f"bad port range {x}")
        lo, hi = x["range"]
        number(lo, 16); number(hi, 16)
        require(lo <= hi, "reversed port range")
        return f"(.range {lo} {hi})"
    return f"(.single {number(x, 16)})"


def network(x, version):
    if isinstance(x, dict):
        require(set(x) == {"prefix"} and set(x["prefix"]) == {"addr", "len"}, f"bad prefix {x}")
        x = str(x["prefix"]["addr"]) + "/" + str(x["prefix"]["len"])
    net = ipaddress.ip_network(x, strict=False)
    require(net.version == version, "address family mismatch")
    return f"{{ addr := {int(net.network_address)}, len := {net.prefixlen} }}"


def networks(right, version):
    result = []
    for x in values(right):
        if isinstance(x, dict) and set(x) == {"range"}:
            require(len(x["range"]) == 2, "bad address range")
            lo, hi = map(ipaddress.ip_address, x["range"])
            require(lo.version == version and hi.version == version and int(lo) <= int(hi), "bad address range")
            result.extend(network(str(net), version) for net in ipaddress.summarize_address_range(lo, hi))
        else:
            result.append(network(x, version))
    return result


def flag(x):
    # nft 1.0.x emits flag masks as arrays; newer versions may use an OR expression.
    if isinstance(x, list):
        result = 0
        for value in x:
            result |= flag(value)
        return result
    if isinstance(x, str):
        require(x in FLAGS, f"unknown flag {x}")
        return FLAGS[x]
    if isinstance(x, dict) and set(x) == {"|"}:
        result = 0
        for v in x["|"]:
            result |= flag(v)
        return result
    return int(number(x, 8))


def condition(m):
    require(set(m) == {"left", "op", "right"} and m["op"] in ("==", "in"), f"unsupported match {m}")
    left, right = m["left"], m["right"]
    require(isinstance(left, dict) and len(left) == 1, f"bad expression {left}")
    if "meta" in left:
        require(set(left["meta"]) == {"key"}, "unsupported meta options")
        key = left["meta"]["key"]
        if key in ("iifname", "oifname"):
            return f".{key[:3]} " + array([string(x) for x in values(right)])
        if key in ("iif", "oif"):
            return f".{key}Index {string(right)}"
        if key == "nfproto":
            require(right in ("ipv4", "ipv6"), "unsupported nfproto")
            return ".family .v4" if right == "ipv4" else ".family .v6"
        if key == "l4proto":
            return ".proto " + array([number(x, 8) for x in values(right)])
        raise ValueError(f"unsupported meta field {key}")
    if "ct" in left:
        require(left["ct"] == {"key": "state"}, "unsupported conntrack expression")
        states = values(right)
        require(all(x in ("new", "established", "related", "invalid", "untracked") for x in states), "bad ct state")
        return ".ct " + array(["." + s for s in states])
    if "payload" in left:
        require(set(left["payload"]) == {"protocol", "field"}, "unsupported raw payload expression")
        proto, field = left["payload"]["protocol"], left["payload"]["field"]
        if proto in ("ip", "ip6"):
            version = 4 if proto == "ip" else 6
            if field in ("saddr", "daddr"):
                tag = "src" if field == "saddr" else "dst"
                return f".{tag}{version} " + array(networks(right, version))
            if field == "version":
                require(right == version, "unsupported IP version predicate")
                return f".family .v{version}"
            if (proto, field) in (("ip", "protocol"), ("ip6", "nexthdr")):
                return f".next .v{version} " + array([number(x, 8) for x in values(right)])
        if proto in ("tcp", "udp", "th") and field in ("sport", "dport"):
            kind = "any" if proto == "th" else proto
            return f".port .{kind} {'true' if field == 'sport' else 'false'} " + array([port(x) for x in values(right)])
        raise ValueError(f"unsupported payload {left}")
    if "&" in left:
        require(isinstance(left["&"], list) and len(left["&"]) == 2, "bad bit operation")
        key, mask = left["&"]
        require(key == {"payload": {"protocol": "tcp", "field": "flags"}}, "only TCP flag masks supported")
        return f".tcpFlags {flag(mask)} {flag(right)}"
    raise ValueError(f"unsupported match expression {left}")


def action(key, value):
    if key in ("accept", "drop", "masquerade"):
        require(value is None, f"unsupported {key} options")
        return "." + key
    if key in ("snat", "dnat"):
        require(isinstance(value, dict) and set(value) <= {"addr", "port"} and "addr" in value, f"unsupported NAT {value}")
        addr = ipaddress.IPv4Address(value["addr"])
        p = "none"
        if "port" in value:
            p = f"(some {port(value['port'])})" if key == "snat" else f"(some {number(value['port'], 16)})"
        return f".{key} {int(addr)} {p}"
    if key == "mangle":
        require(set(value) == {"key", "value"}, "bad mangle")
        if value["key"] == {"meta": {"key": "mark"}}:
            return f".mark {number(value['value'])}"
        if value["key"] == {"tcp option": {"name": "maxseg", "field": "size"}}:
            return f".mss {number(value['value'], 16)}"
        raise ValueError(f"unsupported mangle {value}")
    if key == "ct helper":
        return f".helper {string(value)}"
    raise ValueError(f"unsupported action {key}")


def rule(r):
    require(set(r) <= {"family", "table", "chain", "handle", "expr", "comment"}, f"unknown rule fields {set(r)}")
    conditions = []
    act = None
    for e in r["expr"]:
        require(isinstance(e, dict) and len(e) == 1, f"bad statement {e}")
        key, value = next(iter(e.items()))
        require(act is None, "statement after action not supported")
        if key == "match":
            conditions.append(condition(value))
        else:
            act = action(key, value)
    require(act is not None, "rule without supported action")
    if any(c.startswith(".port .any ") for c in conditions):
        guards = [c for c in conditions if c.startswith(".proto ")]
        require(any(set(map(int, re.findall(r"\\d+", c))) <= {6, 17} for c in guards),
                "generic th port match must be explicitly restricted to TCP/UDP")
    return "{ conditions := " + array(["(" + c + ")" for c in conditions]) + ", action := " + act + " }"


def compile_document(doc):
    require(set(doc) == {"nftables"}, "not an nftables document")
    tables = {}
    chains = {}
    for item in doc["nftables"]:
        require(isinstance(item, dict) and len(item) == 1, "bad nft object")
        tag, obj = next(iter(item.items()))
        if tag == "metainfo":
            continue
        require(tag in ("table", "chain", "rule", "ct helper"), f"unsupported object {tag}")
        if tag == "table":
            require(set(obj) <= {"family", "name", "handle"}, "unknown table options")
            require(obj["family"] in ("ip", "ip6", "inet"), "unsupported table family")
            key = (obj["family"], obj["name"])
            require(key not in tables, "duplicate table")
            tables[key] = {"object": obj, "helpers": [], "chains": []}
        else:
            key = (obj["family"], obj["table"])
            require(key in tables, "object before table declaration")
            if tag == "chain":
                require(set(obj) <= {"family", "table", "name", "handle", "type", "hook", "prio", "policy"}, "unknown chain options")
                require(obj.get("type") in ("filter", "nat") and obj.get("hook") in ("prerouting", "input", "forward", "output", "postrouting"), "regular chains/jump unsupported")
                require(obj.get("policy") in ("accept", "drop") and isinstance(obj.get("prio"), int), "bad policy or priority")
                ck = key + (obj["name"],)
                require(ck not in chains, "duplicate chain")
                c = {"object": obj, "rules": []}
                chains[ck] = c
                tables[key]["chains"].append(c)
            elif tag == "rule":
                ck = key + (obj["chain"],)
                require(ck in chains, "rule before chain")
                chains[ck]["rules"].append(rule(obj))
            else:
                require(set(obj) <= {"family", "table", "name", "handle", "type", "protocol", "l3proto"}, "unknown helper options")
                require(obj["type"] == "tftp" and obj["protocol"] == "udp" and obj.get("l3proto", "inet") == "inet", "unsupported helper")
                tables[key]["helpers"].append('{ name := ' + string(obj["name"]) + ', kind := "tftp" }')
    output = []
    for (family, name), t in tables.items():
        cs = []
        for chain in t["chains"]:
            c = chain["object"]
            rs = ",\n      ".join(chain["rules"])
            cs.append('{ name := ' + string(c["name"]) + f', hook := .{c["hook"]}, kind := .{c["type"]}, priority := ({c["prio"]}), policy := .{c["policy"]}, rules := [\n      ' + rs + '\n    ] }')
        output.append('{ family := .' + family + ', name := ' + string(name) + ', helpers := ' + array(t["helpers"]) + ', chains := [\n    ' + ',\n    '.join(cs) + '\n  ] }')
    require(bool(output), "empty ruleset")
    return output


def generate(doc):
    tables = compile_document(doc)
    return ('import Router.Model\nnamespace Router.Baseline\n'
            '-- Frozen import; edit Router/Ruleset.lean instead.\n'
            'def ruleset : Ruleset := [\n  ' + ',\n  '.join(tables) + '\n]\nend Router.Baseline\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = generate(json.loads(args.source.read_text()))
    if args.check:
        require(args.output.read_text() == result, "baseline Lean import differs from frozen JSON")
        print("PASS: strict frozen JSON import matches Lean data")
    else:
        require(not args.output.exists(), "refusing to overwrite existing baseline; review the change explicitly")
        args.output.write_text(result)
        print(f"Imported {len(compile_document(json.loads(args.source.read_text())))} tables")
