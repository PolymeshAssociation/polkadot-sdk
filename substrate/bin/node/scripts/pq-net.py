#!/usr/bin/env python3
"""Drive steps on a running kitchensink local net: the classical-to-PQ upgrade, seal phase
changes, forged BABE and GRANDPA equivocation reports, and a validator-set change.

Usage: python3 pq-net.py STEP [ARGS]
  spec CLASSICAL_WASM OUT_DIR  write OUT_DIR/classical.json (the `local` spec with the classical
                               runtime and without PQ keys) and OUT_DIR/classical-raw.json
  status                       spec version, seal phase, placeholder count, head, finalized head,
                               seals in the last 20 blocks
  upgrade PQ_WASM              sudo `set_code` from Alice
  rotate                       each validator: `author_rotateKeysWithOwner`, then `set_keys`
  keys                         per validator: whether `NextKeys` holds a real or placeholder
                               key in each PQ slot
  grandpa                      runtime `CurrentSetId`, `Authorities` and PQ set (`GrandpaPqApi`), and
                               each node's GRANDPA set id and finalized head
  phase off|shadow|required    sudo `PqSeal::set_phase` from Alice
  grandpa-phase off|shadow|required
                               sudo `GrandpaPq::set_phase` from Alice
  grandpa-force-phase PHASE DELAY BEST_FINALIZED
                               sudo `GrandpaPq::force_phase` from Alice
  grandpa-stall DELAY BEST_FINALIZED
                               sudo `Grandpa::note_stalled` from Alice: a forced change to the
                               same authorities at the next session rotation
  counters                     each node's `substrate_pq_seal_*` and
                               `substrate_finality_grandpa_pq_*` counters (`--prometheus`), with
                               a node-name prefix such as `polymesh_` dropped
  watch BLOCKS                 per new block: number, spec version, seal phase, seal present,
                               author index, finalized head
  report-babe VICTIM           Bob reports VICTIM for a recent block of VICTIM's and a copy with
                               a changed state root and a re-signed BABE seal; prints the dry-run
                               result, submits, then prints the offence count
  report-grandpa VICTIM        Bob reports two forged prevotes of VICTIM in the current GRANDPA
                               set, signed with VICTIM's ed25519 dev key; prints the dry-run
                               result and submits
  report-grandpa-pq VICTIM     the same with post-quantum signatures by VICTIM's `grpq` dev key,
                               through `GrandpaPq::report_pq_equivocation`
  offences                     the time slots of each offence kind in `Offences`
  join NAME PORT               NAME's stash bonds (kitchensink `pq_tx` only), sets keys from the
                               node on PORT, validates
  chill NAME                   NAME's stash chills
  force-era                    sudo `force_new_era` from Alice
  validators                   session validators, `PqSeal::AuthorityCount`, offence count

Validator i serves RPC on 9950+i (`pq-local-net.sh`). Run from the polkadot-sdk root. The node
binary is `$PQ_BIN` (default `target/release/substrate-node`), the signer `$PQ_TOOL` (default
`target/release/examples/pq_tx`), built for the same runtime features as the net. `keys` reads
the `SessionKeys` layout from `$PQ_SESSION_KEYS`, comma-separated `field:key_type:length` in field
order (default: the kitchensink's, with 1,952 B `pq_seal`, `im_online_pq` and `grandpa_pq`); fields
longer than 33 B are the PQ
slots. `keys` and `rotate` read the validator list from `Session::Validators`; `rotate` takes
`$PQ_VALIDATORS` instead if set.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

BIN = os.environ.get("PQ_BIN", "./target/release/substrate-node")
TOOL = os.environ.get("PQ_TOOL", "./target/release/examples/pq_tx")
VALIDATORS = ["alice", "bob", "charlie", "dave"]
SEAL_PREFIX = "0x05" + b"pqsl".hex()
PHASES = ["off", "shadow", "required"]
SESSION_KEYS = os.environ.get(
    "PQ_SESSION_KEYS",
    "grandpa:gran:32,babe:babe:32,im_online:imon:32,authority_discovery:audi:32,"
    "mixnet:mixn:32,beefy:beef:33,pq_seal:pqsl:1952,im_online_pq:impq:1952,grandpa_pq:grpq:1952",
)


def rpc(port, method, params=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def inspect(suri, scheme="sr25519"):
    out = subprocess.run(
        [BIN, "key", "inspect", "--output-type", "json", "--scheme", scheme, suri],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


def block(port, number=None):
    hash_ = rpc(port, "chain_getBlockHash", [number] if number is not None else [])
    header = rpc(port, "chain_getHeader", [hash_])
    return hash_, header


def sealed(header):
    return any(log.startswith(SEAL_PREFIX) for log in header["digest"]["logs"])


def submit(port, signer, suri, *call, dry_run=False):
    account = inspect(suri)["ss58Address"]
    nonce = rpc(port, "system_accountNextIndex", [account])
    genesis = rpc(port, "chain_getBlockHash", [0])
    version = rpc(port, "state_getRuntimeVersion")
    xt = subprocess.run(
        [TOOL, signer, str(nonce), genesis, str(version["specVersion"]),
         str(version["transactionVersion"]), *call],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if dry_run:
        print(f"{signer}: dry-run {call[0]}: {rpc(port, 'system_dryRun', [xt])}")
    tx = rpc(port, "author_submitExtrinsic", [xt])
    print(f"{signer}: submitted {call[0]} nonce {nonce} tx {tx}")


def spec(classical_wasm, out_dir):
    plain = subprocess.run(
        [BIN, "build-spec", "--chain", "local", "--disable-default-bootnode"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    chain = json.loads(plain)
    genesis = chain["genesis"]["runtimeGenesis"]
    patch = genesis["patch"]
    patch.pop("pqSeal", None)
    for entry in patch["session"]["keys"]:
        entry[2].pop("pq_seal", None)
        entry[2].pop("im_online_pq", None)
        entry[2].pop("grandpa_pq", None)
    with open(classical_wasm, "rb") as f:
        genesis["code"] = "0x" + f.read().hex()
    path = f"{out_dir}/classical.json"
    with open(path, "w") as f:
        json.dump(chain, f, indent=2)
    with open(f"{out_dir}/classical-raw.json", "w") as f:
        subprocess.run(
            [BIN, "build-spec", "--chain", path, "--raw", "--disable-default-bootnode"],
            check=True,
            stdout=f,
        )
    print(f"wrote {path} and {out_dir}/classical-raw.json")


def phase(port=9950, at=None):
    """`PqSeal::Phase` at block `at` (best if `None`), or `-` before the PQ runtime."""
    params = ["0x" + (twox128(b"PqSeal") + twox128(b"Phase")).hex()] + ([at] if at else [])
    raw = rpc(port, "state_getStorage", params)
    if raw is None:
        version = rpc(port, "state_getRuntimeVersion", [at] if at else [])
        has_seal = any(api[0] == "0x" + pq_seal_api_id() for api in version["apis"])
        return "off" if has_seal else "-"
    return PHASES[int(raw[2:4], 16)]


def pq_seal_api_id():
    """The runtime API id of `PqSealApi`: `blake2_64("PqSealApi")`."""
    return hashlib.blake2b(b"PqSealApi", digest_size=8).hexdigest()


def status(port=9950):
    version = rpc(port, "state_getRuntimeVersion")["specVersion"]
    placeholders = storage(port, b"PqSeal", b"PlaceholderKeys")
    placeholders = int.from_bytes(bytes.fromhex(placeholders[2:]), "little") if placeholders else 0
    _, header = block(port)
    head = int(header["number"], 16)
    fin = int(rpc(port, "chain_getHeader", [rpc(port, "chain_getFinalizedHead")])["number"], 16)
    seals = sum(sealed(block(port, n)[1]) for n in range(max(1, head - 19), head + 1))
    print(
        f"spec {version} phase {phase(port)} placeholders {placeholders} head #{head} "
        f"finalized #{fin} sealed {seals}/{min(20, head)} of last 20"
    )


def counters():
    """Each node's PQ seal and GRANDPA PQ counters, from Prometheus on 9615+i."""
    prefixes = ("substrate_pq_seal", "substrate_finality_grandpa_pq_votes",
                "substrate_finality_grandpa_pq_pairs", "substrate_finality_grandpa_pq_failures",
                "substrate_finality_grandpa_pq_global",
                "substrate_finality_grandpa_pq_pairing_delay_seconds_sum",
                "substrate_finality_grandpa_pq_pairing_delay_seconds_count")
    for i, name in enumerate(VALIDATORS):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{9615 + i}/metrics", timeout=10) as r:
                # A node may prefix its metrics with its own name (`polymesh_substrate_...`).
                metrics = [l.split("_", 1)[1] if not l.startswith("#") and l.split("_", 1)[1:]
                           and l.split("_", 1)[1].startswith("substrate_") else l
                           for l in r.read().decode().splitlines()]
                lines = [l for l in metrics if l.startswith(prefixes)]
            print(f"{name}: " + ("; ".join(lines) or "no PQ checks yet"))
        except Exception as e:
            print(f"{name}: {e}")


def xxh64(data, seed):
    """xxHash64 (https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md)."""
    p1, p2, p3, p4, p5 = (
        0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63,
        0x27D4EB2F165667C5,
    )
    m = (1 << 64) - 1
    rotl = lambda x, r: ((x << r) | (x >> (64 - r))) & m
    rnd = lambda acc, lane: (rotl((acc + lane * p2) & m, 31) * p1) & m
    n, i = len(data), 0
    if n >= 32:
        v = [(seed + p1 + p2) & m, (seed + p2) & m, seed, (seed - p1) & m]
        while i + 32 <= n:
            for j in range(4):
                v[j] = rnd(v[j], int.from_bytes(data[i + 8 * j : i + 8 * j + 8], "little"))
            i += 32
        h = (rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)) & m
        for x in v:
            h = ((h ^ rnd(0, x)) * p1 + p4) & m
    else:
        h = (seed + p5) & m
    h = (h + n) & m
    while i + 8 <= n:
        h = (rotl(h ^ rnd(0, int.from_bytes(data[i : i + 8], "little")), 27) * p1 + p4) & m
        i += 8
    if i + 4 <= n:
        h = (rotl(h ^ (int.from_bytes(data[i : i + 4], "little") * p1 & m), 23) * p2 + p3) & m
        i += 4
    while i < n:
        h = (rotl(h ^ (data[i] * p5 & m), 11) * p1) & m
        i += 1
    h = ((h ^ (h >> 33)) * p2) & m
    h = ((h ^ (h >> 29)) * p3) & m
    return h ^ (h >> 32)


def twox128(data):
    return b"".join(xxh64(data, s).to_bytes(8, "little") for s in (0, 1))


def placeholder(tag, who, length):
    """`sp_application_crypto::placeholder_public` of `length` bytes for key type `tag`."""
    out, i = b"", 0
    while len(out) < length:
        data = b"pq-upgrade-placeholder" + tag + compact(len(who)) + who + i.to_bytes(4, "little")
        out += hashlib.blake2b(data, digest_size=32).digest()
        i += 1
    return out[:length]


def session_key_layout():
    """(name, key type, offset, length) of the PQ keys in `SessionKeys`, and its total length."""
    layout, at = [], 0
    for field in SESSION_KEYS.split(","):
        name, tag, length = field.split(":")
        if int(length) > 33:
            layout.append((name, tag.encode(), at, int(length)))
        at += int(length)
    return layout, at


def keys(port=9950):
    """Whether `Session::NextKeys` holds a real or placeholder PQ key in each slot."""
    prefix = twox128(b"Session") + twox128(b"NextKeys")
    names = [n for n in session_validators(port) if n in VALIDATORS] or VALIDATORS
    for name in names:
        who = bytes.fromhex(inspect(f"//{name.capitalize()}//stash")["accountId"][2:])
        key = prefix + xxh64(who, 0).to_bytes(8, "little") + who
        raw = bytes.fromhex((rpc(port, "state_getStorage", ["0x" + key.hex()]) or "0x")[2:])
        layout, total = session_key_layout()
        if len(raw) != total:
            print(f"{name}: NextKeys {len(raw)} B, not a PQ SessionKeys layout")
            continue
        kinds = [
            f"{field} {'placeholder' if raw[at : at + n] == placeholder(tag, who, n) else 'real'}"
            for field, tag, at, n in layout
        ]
        print(f"{name}: " + ", ".join(kinds))


def grandpa(port=9950):
    """Runtime GRANDPA state at the best block and each node's set id and finalized head."""
    set_id = int.from_bytes(bytes.fromhex((storage(port, b"Grandpa", b"CurrentSetId") or "0x00")[2:]), "little")
    auth = bytes.fromhex((storage(port, b"Grandpa", b"Authorities") or "0x00")[2:])
    index = int.from_bytes(bytes.fromhex((storage(port, b"Session", b"CurrentIndex") or "0x00")[2:]), "little")
    _, header = block(port)
    print(f"head #{int(header['number'], 16)} session {index} CurrentSetId {set_id} "
          f"Authorities {auth[0] >> 2 if auth else 0} ({len(auth)} B)")
    try:
        raw = bytes.fromhex(rpc(port, "state_call", ["GrandpaPqApi_pq_set", "0x"])[2:])
        pq_set_id = int.from_bytes(raw[:8], "little")
        n, off = (raw[8] >> 2, 9) if raw[8] & 3 == 0 else (int.from_bytes(raw[8:10], "little") >> 2, 10)
        print(f"PQ set {pq_set_id}: {n} keys, phase {PHASES[raw[off + n * 1952]]}")
    except Exception as e:
        print(f"PQ set: {e}")
    for i, name in enumerate(VALIDATORS):
        try:
            fin = rpc(9950 + i, "chain_getHeader", [rpc(9950 + i, "chain_getFinalizedHead")])
            rounds = rpc(9950 + i, "grandpa_roundState")
            print(f"{name}: finalized #{int(fin['number'], 16)} set {rounds['setId']}")
        except Exception as e:
            print(f"{name}: {e}")


def compact(n):
    if n < 1 << 6:
        return bytes([n << 2])
    if n < 1 << 14:
        return ((n << 2) | 1).to_bytes(2, "little")
    if n < 1 << 30:
        return ((n << 2) | 2).to_bytes(4, "little")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "little")
    return bytes([((len(raw) - 4) << 2) | 3]) + raw


def header_scale(header):
    """SCALE encoding of a header from `chain_getHeader`; each digest log is already SCALE hex."""
    logs = [bytes.fromhex(log[2:]) for log in header["digest"]["logs"]]
    return (
        bytes.fromhex(header["parentHash"][2:])
        + compact(int(header["number"], 16))
        + bytes.fromhex(header["stateRoot"][2:])
        + bytes.fromhex(header["extrinsicsRoot"][2:])
        + compact(len(logs))
        + b"".join(logs)
    )


def babe_pre(header):
    """(authority index, slot) from the BABE pre-runtime digest."""
    prefix = "0x06" + b"BABE".hex()
    log = next(l for l in header["digest"]["logs"] if l.startswith(prefix))
    raw = bytes.fromhex(log[len(prefix) :])
    raw = raw[1:] if raw[0] & 3 == 0 else raw[2:]
    return int.from_bytes(raw[1:5], "little"), int.from_bytes(raw[5:13], "little")


def babe_authorities(port, at=None):
    raw = bytes.fromhex(rpc(port, "state_call", ["BabeApi_current_epoch", "0x", at])[2:])
    n_raw = raw[24:]
    mode = n_raw[0] & 3
    n, off = (n_raw[0] >> 2, 1) if mode == 0 else (int.from_bytes(n_raw[:2], "little") >> 2, 2)
    body = n_raw[off:]
    return ["0x" + body[40 * i : 40 * i + 32].hex() for i in range(n)]


def report_babe(victim, port=9950):
    babe_key = inspect(f"//{victim.capitalize()}")["publicKey"]
    head = int(rpc(port, "chain_getHeader")["number"], 16)
    for n in range(head - 1, max(0, head - 60), -1):
        hash_, header = block(port, n)
        index, slot = babe_pre(header)
        if babe_authorities(port, hash_)[index] == babe_key and sealed(header):
            break
    else:
        sys.exit(f"no sealed block by {victim} in the last 60")
    print(f"{victim}: genuine block #{n} slot {slot}")
    params = "0x" + slot.to_bytes(8, "little").hex() + babe_key[2:]
    owner = rpc(port, "state_call", ["BabeApi_generate_key_ownership_proof", params])
    submit(port, "bob", "//Bob", "report-babe", victim, "0x" + header_scale(header).hex(), owner,
           dry_run=True)


def report_grandpa(victim, pq, port=9950):
    raw = rpc(port, "state_call", ["GrandpaApi_current_set_id", "0x"])
    set_id = int.from_bytes(bytes.fromhex(raw[2:]), "little")
    key = inspect(f"//{victim.capitalize()}", "ed25519")["publicKey"]
    params = "0x" + set_id.to_bytes(8, "little").hex() + key[2:]
    api = "GrandpaPqApi_generate_pq_key_ownership_proof" if pq else "GrandpaApi_generate_key_ownership_proof"
    owner = rpc(port, "state_call", [api, params])
    round_ = 1_000_000 + int(time.time()) % 1_000_000
    print(f"{victim}: set {set_id} round {round_}, {'post-quantum' if pq else 'classical'} report")
    submit(port, "bob", "//Bob", "report-grandpa-pq" if pq else "report-grandpa", victim,
           str(set_id), str(round_), owner, dry_run=True)


def offences(port=9950):
    """`Offences::ConcurrentReportsIndex` time slots per kind, decoded as two u64s when 16 B."""
    prefix = twox128(b"Offences") + twox128(b"ConcurrentReportsIndex")
    for kind in (b"babe:equivocatio", b"grandpa:equivoca", b"im-online:offlin"):
        key = prefix + xxh64(kind, 0).to_bytes(8, "little") + kind
        slots = []
        for k in rpc(port, "state_getKeysPaged", ["0x" + key.hex(), 100]):
            slot = bytes.fromhex(k[2:])[len(key) + 8 + 1:]
            slots.append(tuple(int.from_bytes(slot[i:i + 8], "little") for i in range(0, len(slot), 8)))
        print(f"{kind.decode()}: {len(slots)} {sorted(slots)}")


def storage(port, pallet, item):
    return rpc(port, "state_getStorage", ["0x" + (twox128(pallet) + twox128(item)).hex()])


def session_validators(port=9950):
    """Names of the current session validators, in `Session::Validators` order."""
    raw = bytes.fromhex((storage(port, b"Session", b"Validators") or "0x00")[2:])
    n, body = raw[0] >> 2, raw[1:]
    names = {inspect(f"//{v.capitalize()}//stash")["accountId"]: v
             for v in VALIDATORS + ["eve"]}
    return [names.get("0x" + body[32 * i : 32 * i + 32].hex(), "?") for i in range(n)]


def validators(port=9950):
    print("session validators:", session_validators(port))
    count = bytes.fromhex((storage(port, b"PqSeal", b"AuthorityCount") or "0x00000000")[2:])
    print("PqSeal authorities:", int.from_bytes(count, "little"))
    prefix = "0x" + (twox128(b"Offences") + twox128(b"Reports")).hex()
    print("offence reports:", len(rpc(port, "state_getKeysPaged", [prefix, 100])))


def join(name, node_port, port=9950):
    suri = f"//{name.capitalize()}//stash"
    submit(port, f"{name}_stash", suri, "bond", str(10**18))
    time.sleep(7)
    generated = rpc(node_port, "author_rotateKeysWithOwner", [inspect(suri)["accountId"]])
    submit(port, f"{name}_stash", suri, "set-keys", generated["keys"], generated["proof"])
    time.sleep(7)
    submit(port, f"{name}_stash", suri, "validate")


def rotate():
    names = os.environ.get("PQ_VALIDATORS", "").split() or [
        n for n in session_validators() if n in VALIDATORS
    ] or VALIDATORS
    for name in names:
        port = 9950 + VALIDATORS.index(name)
        stash = inspect(f"//{name.capitalize()}//stash")
        generated = rpc(port, "author_rotateKeysWithOwner", [stash["accountId"]])
        submit(
            port,
            f"{name}_stash",
            f"//{name.capitalize()}//stash",
            "set-keys",
            generated["keys"],
            generated["proof"],
        )


def watch(blocks, port=9950):
    _, header = block(port)
    last = int(header["number"], 16)
    end = last + blocks
    while last < end:
        time.sleep(1)
        _, header = block(port)
        head = int(header["number"], 16)
        for n in range(last + 1, head + 1):
            hash_, h = block(port, n)
            fin = rpc(port, "chain_getHeader", [rpc(port, "chain_getFinalizedHead")])
            version = rpc(port, "state_getRuntimeVersion", [hash_])
            print(
                f"#{n} spec {version['specVersion']} phase {phase(port, h['parentHash'])} "
                f"sealed {sealed(h)} author {babe_pre(h)[0]} finalized #{int(fin['number'], 16)}",
                flush=True,
            )
        last = max(last, head)


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    step, rest = args[0], args[1:]
    if step == "spec" and len(rest) == 2:
        spec(*rest)
    elif step == "status":
        status()
    elif step == "upgrade" and len(rest) == 1:
        submit(9950, "alice", "//Alice", "set-code", rest[0])
    elif step == "rotate":
        rotate()
    elif step == "keys":
        keys()
    elif step == "grandpa":
        grandpa()
    elif step == "phase" and len(rest) == 1 and rest[0] in PHASES:
        submit(9950, "alice", "//Alice", "phase", rest[0])
    elif step == "grandpa-phase" and len(rest) == 1 and rest[0] in PHASES:
        submit(9950, "alice", "//Alice", "grandpa-phase", rest[0])
    elif step == "grandpa-force-phase" and len(rest) == 3 and rest[0] in PHASES:
        submit(9950, "alice", "//Alice", "grandpa-force-phase", *rest)
    elif step == "grandpa-stall" and len(rest) == 2:
        submit(9950, "alice", "//Alice", "grandpa-note-stalled", *rest)
    elif step == "counters":
        counters()
    elif step == "watch" and len(rest) == 1:
        watch(int(rest[0]))
    elif step == "report-babe" and len(rest) == 1:
        report_babe(rest[0])
    elif step in ("report-grandpa", "report-grandpa-pq") and len(rest) == 1:
        report_grandpa(rest[0], step == "report-grandpa-pq")
    elif step == "offences":
        offences()
    elif step == "join" and len(rest) == 2:
        join(rest[0], int(rest[1]))
    elif step == "chill" and len(rest) == 1:
        submit(9950, f"{rest[0]}_stash", f"//{rest[0].capitalize()}//stash", "chill")
    elif step == "force-era":
        submit(9950, "alice", "//Alice", "force-new-era")
    elif step == "validators":
        validators()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
