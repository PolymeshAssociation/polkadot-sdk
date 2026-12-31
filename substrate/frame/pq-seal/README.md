# PQ seal pallet

Post-quantum (PQ) block authorship for BABE chains.

Each block carries a PQ seal: a `Seal(*b"pqsl", sig)` digest item placed before the BABE seal. The
author signs the PQ seal with its `pqsl` session key, an ML-DSA-65 key (FN-DSA-512 under the
`fn-dsa` feature). BABE and its sr25519 VRF are unchanged. An attacker that breaks sr25519 can
pass BABE's checks, but without the author's PQ key its blocks fail the seal check.

The work spans three crates:

| Crate | Role |
|---|---|
| `sp-consensus-pq-seal` | Key type `pqsl`, `PqPhase`, `SIGNING_TAG`, `signing_payload`, the `PqSealApi` runtime API |
| `pallet-pq-seal` (this crate) | Stores the seal keys of the current and next BABE epoch (`Authorities`, `NextAuthorities`) in BABE's validator order, plus the seal `Phase`. Its `equivocation` module checks offence reports |
| `sc-consensus-pq-seal` | `PqSealProposerFactory` seals authored blocks; `PqSealBlockImport` checks imported ones |

The seal signs `SIGNING_TAG || pre_seal_hash`, where `pre_seal_hash` is the header hash with both
seals removed. `Phase` controls production and enforcement:
- **`Off`.** No block is sealed. A present seal is stripped and not checked.
- **`Shadow`.** Authors seal. A missing or invalid seal is logged and counted
  (`substrate_pq_seal_checks_total`, `substrate_pq_seal_failures_total`), and the block accepted.
- **`Required`.** A missing or invalid seal rejects the block. Refused while a current or queued
  validator holds its `placeholder` key.

`AdminOrigin` sets it with `set_phase`, or it can be set at genesis.

## Runtime and node wiring

1. `impl pallet_pq_seal::Config` with `MaxAuthorities` and `AdminOrigin`. Add the pallet to the
   runtime, and add `pub pq_seal: PqSeal` to `SessionKeys`.
2. Implement `sp_consensus_pq_seal::PqSealApi`. `seal_key(slot, authority_index)` returns
   `PqSeal::seal_key(authority_index, next)`. `next` is true when
   `GenesisSlot != 0 && slot >= Babe::current_epoch_start() + EpochDuration`: such a block starts a
   new epoch, so the next set authored it. The phase is `pallet_pq_seal::Phase`.
3. In the node, wrap the BABE block import in
   `PqSealBlockImport::new(babe_import, client, prometheus_registry, seal_overrides)`, and
   pass the wrapper to both the import queue and `start_babe`. Wrap the proposer factory in
   `PqSealProposerFactory`.
4. Offence reports, so that forged classical evidence cannot slash a validator:
   - BABE uses `equivocation::PqKeyOwnerProof` as `KeyOwnerProof`, and
     `PqBabeEquivocationReportSystem` over `pallet_babe::EquivocationReportSystem<.., PqKeyOwnerProofSystem<Historical>, ..>`
     as `EquivocationReportSystem`.
   - Wrap BEEFY's report system in `RejectInPqMode`. Wrap a classical GRANDPA's report system too.

The kitchensink runtime (`substrate/bin/node/runtime`) and node (`substrate/bin/node/cli`) are the
reference wiring.

## Recovering a chain halted in `Required`

If no author can produce a valid seal under `Required`, every block is rejected, including the one
that would carry `set_phase(Shadow)`. `sc-consensus-pq-seal` has two node-local exceptions,
`SealOverrides`:

- **`--pq-seal-override`** (`required_as_shadow`). The node reads `Required` as `Shadow`, so a
  missing or invalid seal is logged, counted and accepted. With enough nodes restarted on it, the
  chain resumes and root lowers the phase. It accepts any unsealed block under `Required`, which is
  the downgrade an attacker holding only sr25519 keys wants, so it is for recovery only.
- **`pqSealExemptions: [[number, hash], ...]`** (`Exemptions`, a chain spec extension). The blocks
  authored under the flag have parents whose state says `Required`, so they stay invalid under the
  on-chain rule, and a node that full-syncs later would stop at the first of them. A release lists
  them by number and block hash, and the flag is dropped. An entry exempts that one block and
  nothing else.

Procedure: restart the nodes with the flag, call `set_phase(Shadow)` once the chain resumes, ship a
release whose chain spec lists the blocks authored between the halt and that call, and restart the
nodes without the flag.

## Bootstrapping a network on the kitchensink

Build the node, with `fast-epochs` for 1-minute epochs. The spec starts in `Off`; set the phase in
it, or later with `set_phase`.

```bash
cargo build --release -p staging-node-cli --features fast-epochs
./target/release/substrate-node build-spec --chain local > pq-spec.json
python3 -c 'import json,sys; p=sys.argv[1]; s=json.load(open(p)); s["genesis"]["runtimeGenesis"]["patch"]["pqSeal"]={"phase":"Shadow"}; json.dump(s,open(p,"w"),indent=2)' pq-spec.json
```

**Dev keys.** This starts Alice to Dave from their dev seeds:

```bash
substrate/bin/node/scripts/pq-local-net.sh --chain pq-spec.json
```

Node `i` uses p2p port `30340+i` and RPC port `9950+i`. `--no-pq-seal dave` starts Dave without
his `pqsl` key: under `Shadow` his blocks are accepted and counted, under `Required` his
proposals fail.

**Generated keys.** `key insert` cannot create ML-DSA keys, so each validator's node
generates its own keys:

1. Start a throwaway node per validator with `--rpc-methods unsafe` and a `--keystore-path` that
   outlives it. The default keystore sits under the chain id, which changes with the spec.
2. Run `substrate/bin/node/scripts/pq-session-keys.py http://127.0.0.1:<rpc-port> --spec pq-spec.json --index <i>`.
   It calls `author_rotateKeys`, decodes the keys with the `SessionKeys_decode_session_keys`
   runtime API, and writes them into entry `i` of `session.keys`. Stop the throwaway nodes.
3. Start each validator with `--chain pq-spec.json --validator --keystore-path <same path>`. Use a
   fixed node key on the first node and `--bootnodes` on the others.
4. Check that each block's digest ends with a 3,316 B `pqsl` seal followed by the BABE seal, and
   that finality follows the head. `pq-digests.py` prints the digest items.

To join a running chain, a validator calls `author_rotateKeysWithOwner(owner)` and submits
`session.set_keys(keys, proof)` from the owner account. This path is not tested yet.

The design and threat model are in Polymesh's
[`pqc-consensus-poc.md`](https://github.com/PolymeshAssociation/Polymesh/blob/pqc-consensus/docs/plans/pqc-consensus-poc.md).
