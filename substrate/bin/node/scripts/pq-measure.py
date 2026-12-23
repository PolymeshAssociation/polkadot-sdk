#!/usr/bin/env python3
"""Phase-6 measurements over a running local net.

Usage: python3 pq-measure.py [port] [blocks]       header digest sizes of the last blocks
       python3 pq-measure.py justifications PORT N  sizes of the next N GRANDPA justifications
       python3 pq-measure.py metrics SECONDS PORT...
                                                    over SECONDS, from each node's Prometheus
                                                    port: block import time per block, GRANDPA
                                                    notification bytes sent per round.
                                                    `substrate_finality_grandpa_round` is a gauge
                                                    that restarts at an authority-set change, so
                                                    bytes per round is exact only when the window
                                                    does not span a set change
"""

import base64
import json
import os
import re
import socket
import sys
import time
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


def ws_subscribe(port, method, count):
    """Minimal RFC 6455 client: send one subscription request, return `count` notifications."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=120)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(
        (
            f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += sock.recv(4096)
    buf = buf.split(b"\r\n\r\n", 1)[1]

    def recv_exact(n):
        nonlocal buf
        while len(buf) < n:
            buf += sock.recv(65536)
        out, buf = buf[:n], buf[n:]
        return out

    def send(text):
        data = text.encode()
        mask = os.urandom(4)
        head = bytes([0x81])
        if len(data) < 126:
            head += bytes([0x80 | len(data)])
        else:
            head += bytes([0x80 | 126]) + len(data).to_bytes(2, "big")
        sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv():
        message = b""
        while True:
            b0, b1 = recv_exact(2)
            n = b1 & 0x7F
            if n == 126:
                n = int.from_bytes(recv_exact(2), "big")
            elif n == 127:
                n = int.from_bytes(recv_exact(8), "big")
            payload = recv_exact(n)
            if b0 & 0x0F >= 0x8:
                if b0 & 0x0F == 0x9:
                    mask = os.urandom(4)
                    pong = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                    sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + mask + pong)
                continue
            message += payload
            if b0 & 0x80:
                return message

    send(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}))
    out = []
    while len(out) < count:
        msg = json.loads(recv())
        if "params" in msg:
            out.append(msg["params"]["result"])
    sock.close()
    return out


def scrape(port):
    text = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=10).read().decode()
    values = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.rpartition(" ")
            try:
                values[name] = float(value)
            except ValueError:
                pass
    return values


def metric_sum(values, pattern):
    return sum(v for k, v in values.items() if re.fullmatch(pattern, k))


def metrics(seconds, ports):
    before = {p: scrape(p) for p in ports}
    time.sleep(seconds)
    after = {p: scrape(p) for p in ports}
    for p in ports:
        d = lambda pattern: metric_sum(after[p], pattern) - metric_sum(before[p], pattern)
        imports = d(r"substrate_block_verification_and_import_time_count.*")
        import_s = d(r"substrate_block_verification_and_import_time_sum.*")
        gossip = d(r'substrate_sub_libp2p_notifications_sizes_sum\{direction="out",protocol="[^"]*/grandpa/[^"]*".*\}')
        rounds = d(r"substrate_finality_grandpa_round.*")
        per_block = f"{1000 * import_s / imports:.2f} ms" if imports else "-"
        per_round = f"{gossip / rounds:,.0f} B" if rounds else "-"
        print(f"port {p}: {imports:.0f} blocks imported, {per_block} per block; "
              f"{rounds:.0f} GRANDPA rounds, {gossip:,.0f} B sent, {per_round} per round")


def log_len(log_hex):
    return (len(log_hex) - 2) // 2


if len(sys.argv) > 1 and sys.argv[1] == "justifications":
    for j in ws_subscribe(int(sys.argv[2]), "grandpa_subscribeJustifications", int(sys.argv[3])):
        print("justification bytes:", (len(j) - 2) // 2)
    sys.exit()
if len(sys.argv) > 1 and sys.argv[1] == "metrics":
    metrics(float(sys.argv[2]), [int(p) for p in sys.argv[3:]])
    sys.exit()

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
