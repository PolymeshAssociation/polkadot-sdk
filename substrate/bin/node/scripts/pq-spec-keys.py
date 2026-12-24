#!/usr/bin/env python3
"""Print raw-hex session keys for a validator index from a chain spec.

Usage: python3 pq-spec-keys.py SPEC_FILE VALIDATOR_INDEX
Output: one `key_type hex_public` line per session key, excluding pq_seal.
"""

import json
import subprocess
import sys

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58dec(s):
    n = 0
    for c in s:
        n = n * 58 + ALPHABET.index(c)
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def ss58_to_hex(s):
    raw = b58dec(s)
    # First byte is the network prefix; last two are the checksum.
    return "0x" + raw[1:-2].hex()

spec_file, index = sys.argv[1], int(sys.argv[2])
# Resolve a chain id to a spec file via build-spec if needed.
if spec_file not in ("local", "dev", "staging"):
    with open(spec_file) as f:
        spec = json.load(f)
else:
    spec = json.loads(
        subprocess.check_output(
            ["./target/release/substrate-node", "build-spec", "--chain", spec_file],
            stderr=subprocess.DEVNULL,
        )
    )

keys = spec["genesis"]["runtimeGenesis"]["patch"]["session"]["keys"][index][2]
# A hybrid GRANDPA key (1,984 B) is filed under `grpq`; `grandpa_pq` sits beside an ed25519 one.
KEY_TYPES = [
    ("grandpa", "grpq" if len(ss58_to_hex(keys["grandpa"])) > 2 + 64 else "gran"),
    ("babe", "babe"),
    ("im_online", "imon"),
    ("authority_discovery", "audi"),
    ("mixnet", "mixn"),
    ("beefy", "beef"),
] + ([("grandpa_pq", "grpq")] if "grandpa_pq" in keys else [])
# SessionKeys field order: grandpa, babe, im_online, authority_discovery, mixnet, beefy, pq_seal.
for name, key_type in KEY_TYPES:
    print(key_type, ss58_to_hex(keys[name]))
