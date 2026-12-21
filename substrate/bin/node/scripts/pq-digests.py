#!/usr/bin/env python3
"""Print each digest item's engine id and length for the last N blocks over RPC.

Usage: python3 pq-digests.py [port] [count]
"""

import json
import sys
import urllib.request


def rpc(port, method, params=[]):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]


def compact(b, i):
    x = b[i]
    mode = x & 3
    if mode == 0:
        return x >> 2, i + 1
    if mode == 1:
        return (x >> 2) | (b[i + 1] << 6), i + 2
    if mode == 2:
        return (x >> 2) | (b[i + 1] << 6) | (b[i + 2] << 14), i + 3
    n = (x >> 2) + 4
    return int.from_bytes(b[i + 1 : i + 1 + n], "little"), i + 1 + n


def describe(log_hex):
    b = bytes.fromhex(log_hex[2:])
    mode = b[0]
    if mode in (0, 1, 2, 3, 4, 5, 6, 7):
        engine = b[1:5]
        try:
            name = engine.decode()
        except UnicodeDecodeError:
            name = engine.hex()
        rest = b[5:]
        if rest and mode in (5, 6):
            ln, _ = compact(rest, 0)
            return f"mode{mode}:{name} payload={ln}B item={len(b)}B"
        return f"mode{mode}:{name} item={len(b)}B"
    return f"mode{mode} item={len(b)}B"


MODE = {
    0: "PreRuntime",
    1: "Consensus",
    2: "Seal",
    3: "Attestation",
    4: "RuntimeEnvironmentUpdated",
    5: "ForceReason",
}

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9950
n_blocks = int(sys.argv[2]) if len(sys.argv) > 2 else 6
header = rpc(port, "chain_getHeader")
fin_header = rpc(port, "chain_getHeader", [rpc(port, "chain_getFinalizedHead")])
print("head number:", int(header["number"], 16), "finalized number:", int(fin_header["number"], 16))

cur = header
for _ in range(n_blocks):
    logs = [describe(x) for x in cur["digest"]["logs"]]
    print(f"block {int(cur['number'], 16)}: " + ", ".join(logs))
    if cur["parentHash"] == "0x" + "00" * 32:
        break
    cur = rpc(port, "chain_getHeader", [cur["parentHash"]])
