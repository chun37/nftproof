"""Pure strict comparison of nft JSON; performs no network or nft writes."""
import ipaddress
import re
import router_import as compiler


def normalize(doc):
    # Fully validate every object and expression before any normalization.
    compiler.compile_document(doc)
    result = []
    for item in doc["nftables"]:
        key, obj = next(iter(item.items()))
        if key == "metainfo":
            continue
        obj = {k: v for k, v in obj.items() if k not in ("handle", "comment")}
        if key == "rule":
            conditions, actions, protocols = [], [], []
            for expr in obj.pop("expr"):
                tag, value = next(iter(expr.items()))
                if tag != "match":
                    actions.append(compiler.action(tag, value))
                    continue
                c = compiler.condition(value)
                if re.match(r"\.(src|dst)[46] ", c):
                    # nft may merge adjacent set elements into ranges. Canonicalize
                    # the exact address union, rather than skipping address checks.
                    version = 4 if c.startswith((".src4", ".dst4")) else 6
                    nets = []
                    for addr, length in re.findall(r"addr := (\d+), len := (\d+)", c):
                        cls = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
                        nets.append(cls((int(addr), int(length))))
                    c = c.split(" ", 1)[0] + " " + str([str(n) for n in ipaddress.collapse_addresses(nets)])
                if c.startswith(".proto "):
                    protocols.append(set(map(int, re.findall(r"\d+", c))))
                    continue
                m = re.match(r"\.port \.(tcp|udp|any) ", c)
                if m:
                    protocols.append({6} if m[1] == "tcp" else {17} if m[1] == "udp" else {6, 17})
                    c = c.replace(".port ." + m[1], ".port .any", 1)
                if c.startswith(".tcpFlags"):
                    protocols.append({6})
                conditions.append(c)
            if protocols:
                allowed = set.intersection(*protocols)
                conditions.append("effective-l4proto:" + str(sorted(allowed)))
            obj["conditions"] = sorted(set(conditions))
            obj["actions"] = actions
        result.append({key: obj})
    return result


