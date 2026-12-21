#!/usr/bin/env python3
"""Phase-6 measurements over a running local net: header sizes and GRANDPA justification size.

Usage: python3 pq-measure.py [port] [blocks]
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
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]


def log_len(log_hex):
    return (len(log_hex) - 2) // 2


port = int(sys.argv[1]) if len(sys.argv) > 1 else 9950
n_blocks = int(sys.argv[2]) if len(sys.argv) > 2 else 3

head = rpc(port, "chain_getHeader")
fin_hash = rpc(port, "chain_getFinalizedHead")
print("head:", int(head["number"], 16), "finalized:", int(rpc(port, "chain_getHeader", [fin_hash])["number"], 16))

header = head
for _ in range(n_blocks):
    logs = header["digest"]["logs"]
    pq = [log_len(x) for x in logs if bytes.fromhex(x[4:12]) == b"pqsl"]
    babe_seal = [
        log_len(x)
        for x in logs
        if bytes.fromhex(x[4:12]) == b"BABE" and x[2:4] == "05"
    ]
    print(
        f"block {int(header['number'], 16)}: pq_seal={pq} babe_seal={babe_seal} "
        f"digest_logs={len(logs)}"
    )
    if header["parentHash"] == "0x" + "00" * 32:
        break
    header = rpc(port, "chain_getHeader", [header["parentHash"]])

# Finality proof size via GRANDPA RPC (argument is a block number).
try:
    fin_number = int(rpc(port, "chain_getHeader", [rpc(port, "chain_getFinalizedHead")])["number"], 16)
    proof = rpc(port, "grandpa_proveFinality", [fin_number])
    print("grandpa_proveFinality bytes:", (len(proof) - 2) // 2 if isinstance(proof, str) else "-")
except RuntimeError as e:
    print("grandpa_proveFinality:", str(e)[:120])
