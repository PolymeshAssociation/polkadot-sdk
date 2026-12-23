// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Prints a signed kitchensink extrinsic, hex-encoded, for the PQ local-net runs.
//!
//! Usage: `pq_tx SIGNER NONCE GENESIS_HASH SPEC_VERSION TX_VERSION CALL...`, with `SIGNER` a dev
//! keyring name (`alice`, `alice_stash`, ...) and `CALL` one of `set-code WASM_PATH`,
//! `seal-required true|false`, `force-new-era` (each through sudo), `set-keys KEYS_HEX PROOF_HEX`,
//! `bond VALUE`, `validate`, `chill`, `report-babe VICTIM HEADER_HEX OWNER_PROOF_HEX`, or
//! `report-babe-pair VICTIM HEADER_HEX HEADER_HEX OWNER_PROOF_HEX`. `report-babe` reports `VICTIM`
//! for `HEADER_HEX` and a copy with a different state root and a BABE seal re-signed with
//! `VICTIM`'s sr25519 key, its PQ seal left as is; `report-babe-pair` for the two headers given.
//! `OWNER_PROOF_HEX` is the output of `BabeApi_generate_key_ownership_proof`.

use codec::{Decode, Encode};
use kitchensink_runtime::{
	BabeCall, CheckedExtrinsic, Header, PqSealCall, RewardDestination, RuntimeCall, SessionCall,
	SessionKeys, StakingCall, SudoCall, SystemCall, ValidatorPrefs,
};
use node_testing::keyring::{sign, tx_ext};
use sp_consensus_babe::{
	digests::{CompatibleDigestItem, PreDigest},
	EquivocationProof, OpaqueKeyOwnershipProof,
};
use sp_core::Pair;
use sp_keyring::Sr25519Keyring;
use sp_runtime::{
	generic::{Era, ExtrinsicFormat},
	traits::Header as _,
	DigestItem,
};

fn hex(s: &str) -> Vec<u8> {
	let s = s.trim_start_matches("0x");
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
		.collect()
}

fn keyring(name: &str) -> Sr25519Keyring {
	let (base, stash) = match name.strip_suffix("_stash") {
		Some(base) => (base, true),
		None => (name, false),
	};
	let key = match base {
		"alice" => [Sr25519Keyring::Alice, Sr25519Keyring::AliceStash],
		"bob" => [Sr25519Keyring::Bob, Sr25519Keyring::BobStash],
		"charlie" => [Sr25519Keyring::Charlie, Sr25519Keyring::CharlieStash],
		"dave" => [Sr25519Keyring::Dave, Sr25519Keyring::DaveStash],
		"eve" => [Sr25519Keyring::Eve, Sr25519Keyring::EveStash],
		_ => panic!("unknown signer {name}"),
	};
	key[stash as usize]
}

fn sudo(call: RuntimeCall) -> RuntimeCall {
	RuntimeCall::Sudo(SudoCall::sudo { call: Box::new(call) })
}

fn forged_babe_report(victim: &str, header: &str, owner: &str) -> RuntimeCall {
	let first = Header::decode(&mut &hex(header)[..]).unwrap();
	let mut second = first.clone();
	second.digest_mut().pop();
	second.state_root.0[0] ^= 1;
	let signature = keyring(victim).pair().sign(second.hash().as_ref());
	second.digest_mut().push(DigestItem::babe_seal(signature.into()));
	babe_report(victim, header, second, owner)
}

fn babe_report(victim: &str, first: &str, second: Header, owner: &str) -> RuntimeCall {
	let first = Header::decode(&mut &hex(first)[..]).unwrap();
	let offender: sp_consensus_babe::AuthorityId = keyring(victim).pair().public().into();
	let slot = first
		.digest()
		.logs()
		.iter()
		.find_map(|item| item.as_babe_pre_digest())
		.map(|pre: PreDigest| pre.slot())
		.unwrap();
	let owner = Option::<OpaqueKeyOwnershipProof>::decode(&mut &hex(owner)[..])
		.unwrap()
		.expect("no key ownership proof")
		.decode::<pallet_pq_seal::equivocation::PqKeyOwnerProof>()
		.unwrap();
	let proof = EquivocationProof { offender, slot, first_header: first, second_header: second };
	RuntimeCall::Babe(BabeCall::report_equivocation {
		equivocation_proof: Box::new(proof),
		key_owner_proof: owner,
	})
}

fn main() {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let [signer, nonce, genesis, spec_version, tx_version, call @ ..] = &args[..] else {
		panic!("usage: SIGNER NONCE GENESIS_HASH SPEC_VERSION TX_VERSION CALL...");
	};
	let call = match &call.iter().map(String::as_str).collect::<Vec<_>>()[..] {
		["set-code", path] => {
			sudo(RuntimeCall::System(SystemCall::set_code { code: std::fs::read(path).unwrap() }))
		},
		["seal-required", required] => sudo(RuntimeCall::PqSeal(PqSealCall::set_seal_required {
			required: required.parse().unwrap(),
		})),
		["force-new-era"] => sudo(RuntimeCall::Staking(StakingCall::force_new_era {})),
		["set-keys", keys, proof] => RuntimeCall::Session(SessionCall::set_keys {
			keys: Box::new(SessionKeys::decode(&mut &hex(keys)[..]).unwrap()),
			proof: hex(proof),
		}),
		["bond", value] => RuntimeCall::Staking(StakingCall::bond {
			value: value.parse().unwrap(),
			payee: RewardDestination::Staked,
		}),
		["validate"] => {
			RuntimeCall::Staking(StakingCall::validate { prefs: ValidatorPrefs::default() })
		},
		["chill"] => RuntimeCall::Staking(StakingCall::chill {}),
		["report-babe", victim, header, owner] => forged_babe_report(victim, header, owner),
		["report-babe-pair", victim, first, second, owner] => {
			babe_report(victim, first, Header::decode(&mut &hex(second)[..]).unwrap(), owner)
		},
		_ => panic!("unknown call {call:?}"),
	};
	let mut ext = tx_ext(nonce.parse().unwrap(), 0);
	ext.5 = frame_system::CheckEra::from(Era::Immortal);
	let genesis: [u8; 32] = hex(genesis).try_into().unwrap();
	let xt = CheckedExtrinsic {
		format: ExtrinsicFormat::Signed(keyring(signer).to_account_id(), ext),
		function: call,
	};
	let signed =
		sign(xt, spec_version.parse().unwrap(), tx_version.parse().unwrap(), genesis, None);
	println!("0x{}", signed.encode().iter().map(|b| format!("{b:02x}")).collect::<String>());
}
