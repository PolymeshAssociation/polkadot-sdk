// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Offence reports by seal phase and GRANDPA set phase, on the local preset at block 1.

use super::*;
use codec::Encode;
use frame_support::{assert_err, assert_ok, dispatch::DispatchResultWithPostInfo};
use sp_consensus_babe::{
	digests::{CompatibleDigestItem, PreDigest, SecondaryPlainPreDigest},
	Slot,
};
use sp_consensus_pq_seal::PqPhase;
use sp_core::{Pair as _, H256};
use sp_runtime::{traits::Header as _, Digest, DigestItem, DispatchError};

const SLOT: u64 = 100;
const PQ_EVIDENCE_NEEDED: DispatchError =
	DispatchError::Other("offence reports need PQ evidence in this seal phase");

fn pair<P: sp_core::Pair>(name: &str) -> P {
	P::from_string(&format!("//{name}"), None).unwrap()
}

fn reporter() -> AccountId {
	pair::<sp_core::sr25519::Pair>("Bob").public().into()
}

fn merge(a: &mut serde_json::Value, b: serde_json::Value) {
	match (a, b) {
		(serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
			for (k, v) in b {
				merge(a.entry(k).or_insert(serde_json::Value::Null), v);
			}
		},
		(a, b) => *a = b,
	}
}

fn pre_digest() -> DigestItem {
	DigestItem::babe_pre_digest(PreDigest::SecondaryPlain(SecondaryPlainPreDigest {
		authority_index: 0,
		slot: Slot::from(SLOT),
	}))
}

/// Local-preset state with block 1 initialized at `SLOT` and the seal `phase`.
fn new_ext(phase: PqPhase) -> sp_io::TestExternalities {
	let patch = genesis_config_presets::get_preset(
		&sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET.into(),
	)
	.unwrap();
	let mut config = serde_json::to_value(RuntimeGenesisConfig::default()).unwrap();
	merge(&mut config, serde_json::from_slice(&patch).unwrap());
	let storage = serde_json::from_value::<RuntimeGenesisConfig>(config)
		.unwrap()
		.build_storage()
		.unwrap();
	let mut ext = sp_io::TestExternalities::new(storage);
	ext.execute_with(|| {
		let parent = System::block_hash(0);
		let digest = Digest { logs: vec![pre_digest()] };
		Executive::initialize_block(&Header::new(1, H256::zero(), H256::zero(), parent, digest));
		pallet_pq_seal::Phase::<Runtime>::put(phase);
	});
	ext
}

fn babe_seal(header: &mut Header) {
	let signature = pair::<sp_consensus_babe::AuthorityPair>("Alice").sign(header.hash().as_ref());
	header.digest_mut().push(DigestItem::babe_seal(signature));
}

/// Block 2 at `SLOT` by Alice, with `state_root` filled with `root`, PQ-sealed when `pq`, then
/// BABE-sealed.
fn header(root: u8, pq: bool) -> Header {
	let mut header = Header::new(
		2,
		H256::zero(),
		H256::repeat_byte(root),
		System::block_hash(1),
		Digest { logs: vec![pre_digest()] },
	);
	if pq {
		let payload = sp_consensus_pq_seal::signing_payload(header.hash().as_ref());
		let signature = pair::<sp_consensus_pq_seal::AuthorityPair>("Alice").sign(&payload);
		let raw = AsRef::<[u8]>::as_ref(&signature).to_vec();
		header.digest_mut().push(DigestItem::Seal(sp_consensus_pq_seal::ENGINE_ID, raw));
	}
	babe_seal(&mut header);
	header
}

fn report_babe(first_header: Header, second_header: Header) -> DispatchResultWithPostInfo {
	let offender = pair::<sp_consensus_babe::AuthorityPair>("Alice").public();
	let pq_key = pair::<sp_consensus_pq_seal::AuthorityPair>("Alice").public();
	let owner = pallet_pq_seal::equivocation::PqKeyOwnerProofSystem::<Historical>::prove_with_pq(
		offender.clone(),
		pq_key,
	)
	.unwrap();
	let proof = sp_consensus_babe::EquivocationProof {
		offender,
		slot: Slot::from(SLOT),
		first_header,
		second_header,
	};
	Babe::report_equivocation(RuntimeOrigin::signed(reporter()), Box::new(proof), owner)
}

fn offence_reported() -> bool {
	System::events().iter().any(|record| {
		matches!(record.event, RuntimeEvent::Offences(pallet_offences::Event::Offence { .. }))
	})
}

#[test]
fn babe_report_with_classical_seals_is_rejected_when_required() {
	new_ext(PqPhase::Required).execute_with(|| {
		assert_err!(
			report_babe(header(1, false), header(2, false)).map_err(|e| e.error),
			DispatchError::Other("invalid PQ seal on BABE equivocation")
		);
		assert!(!offence_reported());
	});
}

#[test]
fn babe_report_with_classical_seals_is_accepted_in_shadow() {
	new_ext(PqPhase::Shadow).execute_with(|| {
		assert_ok!(report_babe(header(1, false), header(2, false)));
		assert!(offence_reported());
	});
}

#[test]
fn babe_report_with_pq_seals_is_accepted_when_required() {
	new_ext(PqPhase::Required).execute_with(|| {
		assert_ok!(report_babe(header(1, true), header(2, true)));
		assert!(offence_reported());
	});
}

#[test]
fn babe_report_with_resigned_babe_seal_is_rejected_when_required() {
	new_ext(PqPhase::Required).execute_with(|| {
		let first = header(1, true);
		let mut second = first.clone();
		second.digest_mut().pop();
		babe_seal(&mut second);
		assert_ne!(first.hash(), second.hash());
		assert_err!(
			report_babe(first, second).map_err(|e| e.error),
			DispatchError::Other("invalid PQ seal on BABE equivocation")
		);
		assert!(!offence_reported());
	});
}

#[test]
fn beefy_double_voting_report_is_rejected_when_required() {
	use sp_consensus_beefy::{
		ecdsa_crypto::Pair as BeefyPair, known_payloads::MMR_ROOT_ID, Commitment,
		DoubleVotingProof, Payload, VoteMessage,
	};
	new_ext(PqPhase::Required).execute_with(|| {
		let key = pair::<BeefyPair>("Alice");
		let vote = |root: u8| {
			let commitment = Commitment {
				payload: Payload::from_single_entry(MMR_ROOT_ID, vec![root]),
				block_number: 1u32,
				validator_set_id: 0,
			};
			let signature = key.sign(&commitment.encode());
			VoteMessage { commitment, id: key.public(), signature }
		};
		let proof = DoubleVotingProof { first: vote(1), second: vote(2) };
		let owner = Historical::prove((sp_consensus_beefy::KEY_TYPE, key.public())).unwrap();
		assert_err!(
			Beefy::report_double_voting(RuntimeOrigin::signed(reporter()), Box::new(proof), owner)
				.map_err(|e| e.error),
			PQ_EVIDENCE_NEEDED
		);
		assert!(!offence_reported());
	});
}

const ROUND: u64 = 3;

type GrandpaEquivocation = sp_consensus_grandpa::Equivocation<H256, BlockNumber>;
type PqEquivocationProof = sp_consensus_grandpa::pq::PqEquivocationProof<H256, BlockNumber>;

/// Local-preset state at block 1 with GRANDPA set 0 in `phase`.
fn new_grandpa_ext(phase: PqPhase) -> sp_io::TestExternalities {
	let mut ext = new_ext(PqPhase::Off);
	ext.execute_with(|| pallet_grandpa_pq::SetIdPhase::<Runtime>::insert(0, phase));
	ext
}

/// Two prevotes of Alice in set 0, signed with her GRANDPA key, and their post-quantum signatures
/// by `pq_signer`'s key.
fn grandpa_equivocation(pq_signer: &str) -> PqEquivocationProof {
	let key = pair::<sp_consensus_grandpa::AuthorityPair>("Alice");
	let pq_key = pair::<sp_consensus_grandpa::pq::AuthorityPair>(pq_signer);
	let vote = |n: u8| {
		let prevote =
			finality_grandpa::Prevote { target_hash: H256::repeat_byte(n), target_number: 1 };
		let message = finality_grandpa::Message::Prevote(prevote.clone());
		let signature = key.sign(&sp_consensus_grandpa::localized_payload(ROUND, 0, &message));
		let pq_signature =
			pq_key.sign(&sp_consensus_grandpa::pq::signing_payload(ROUND, 0, &message));
		((prevote, signature), pq_signature)
	};
	let ((first, first_signature), (second, second_signature)) = (vote(1), vote(2));
	let equivocation = GrandpaEquivocation::Prevote(finality_grandpa::Equivocation {
		round_number: ROUND,
		identity: key.public(),
		first,
		second,
	});
	PqEquivocationProof { set_id: 0, equivocation, first_signature, second_signature }
}

fn report_grandpa(proof: &PqEquivocationProof) -> DispatchResultWithPostInfo {
	let offender = pair::<sp_consensus_grandpa::AuthorityPair>("Alice").public();
	let owner = Historical::prove((sp_consensus_grandpa::KEY_TYPE, offender)).unwrap();
	Grandpa::report_equivocation(
		RuntimeOrigin::signed(reporter()),
		Box::new(proof.classical()),
		owner,
	)
}

/// Reports `proof` with a key ownership proof of Alice's GRANDPA key and `pq_owner`'s
/// post-quantum key.
fn report_grandpa_pq(proof: PqEquivocationProof, pq_owner: &str) -> DispatchResultWithPostInfo {
	let offender = pair::<sp_consensus_grandpa::AuthorityPair>("Alice").public();
	let pq_key = pair::<sp_consensus_grandpa::pq::AuthorityPair>(pq_owner).public();
	let owner =
		pallet_grandpa_pq::PqKeyOwnerProofSystem::<Historical>::prove_with_pq(offender, pq_key)
			.unwrap();
	GrandpaPq::report_pq_equivocation(RuntimeOrigin::signed(reporter()), Box::new(proof), owner)
}

fn grandpa_offence_reported() -> bool {
	System::events().iter().any(|record| {
		matches!(
			record.event,
			RuntimeEvent::Offences(pallet_offences::Event::Offence { kind, .. })
				if kind == *b"grandpa:equivoca"
		)
	})
}

#[test]
fn grandpa_classical_report_is_rejected_when_required() {
	new_grandpa_ext(PqPhase::Required).execute_with(|| {
		let proof = grandpa_equivocation("Alice");
		assert_err!(
			report_grandpa(&proof).map_err(|e| e.error),
			pallet_grandpa_pq::Error::<Runtime>::PqEvidenceRequired
		);
		let offender = pair::<sp_consensus_grandpa::AuthorityPair>("Alice").public();
		let call = pallet_grandpa::Call::report_equivocation_unsigned {
			equivocation_proof: Box::new(proof.classical()),
			key_owner_proof: Historical::prove((sp_consensus_grandpa::KEY_TYPE, offender)).unwrap(),
		};
		assert!(Grandpa::validate_unsigned(TransactionSource::Local, &call).is_err());
		assert!(!grandpa_offence_reported());
	});
}

#[test]
fn grandpa_classical_report_is_accepted_in_shadow() {
	new_grandpa_ext(PqPhase::Shadow).execute_with(|| {
		assert_ok!(report_grandpa(&grandpa_equivocation("Alice")));
		assert!(grandpa_offence_reported());
	});
}

#[test]
fn grandpa_pq_report_is_accepted_when_required() {
	new_grandpa_ext(PqPhase::Required).execute_with(|| {
		let proof = grandpa_equivocation("Alice");
		let offender = pair::<sp_consensus_grandpa::AuthorityPair>("Alice").public();
		let pq_key = pair::<sp_consensus_grandpa::pq::AuthorityPair>("Alice").public();
		let call = pallet_grandpa_pq::Call::report_pq_equivocation_unsigned {
			equivocation_proof: Box::new(proof.clone()),
			key_owner_proof: pallet_grandpa_pq::PqKeyOwnerProofSystem::<Historical>::prove_with_pq(
				offender, pq_key,
			)
			.unwrap(),
		};
		assert!(GrandpaPq::validate_unsigned(TransactionSource::Local, &call).is_ok());
		assert!(GrandpaPq::validate_unsigned(TransactionSource::External, &call).is_err());
		assert_ok!(report_grandpa_pq(proof, "Alice"));
		assert!(grandpa_offence_reported());
	});
}

#[test]
fn grandpa_pq_report_with_swapped_pq_signatures_is_rejected() {
	new_grandpa_ext(PqPhase::Required).execute_with(|| {
		let mut proof = grandpa_equivocation("Alice");
		core::mem::swap(&mut proof.first_signature, &mut proof.second_signature);
		assert_err!(
			report_grandpa_pq(proof, "Alice").map_err(|e| e.error),
			pallet_grandpa_pq::Error::<Runtime>::InvalidEquivocationProof
		);
		assert!(!grandpa_offence_reported());
	});
}

#[test]
fn grandpa_pq_report_with_another_validators_pq_key_is_rejected() {
	new_grandpa_ext(PqPhase::Required).execute_with(|| {
		assert_err!(
			report_grandpa_pq(grandpa_equivocation("Bob"), "Bob").map_err(|e| e.error),
			pallet_grandpa_pq::Error::<Runtime>::InvalidKeyOwnershipProof
		);
		assert!(!grandpa_offence_reported());
	});
}

#[test]
fn grandpa_pq_and_classical_reports_are_one_offence() {
	new_grandpa_ext(PqPhase::Shadow).execute_with(|| {
		let proof = grandpa_equivocation("Alice");
		assert_ok!(report_grandpa(&proof));
		assert_err!(
			report_grandpa_pq(proof, "Alice").map_err(|e| e.error),
			pallet_grandpa_pq::Error::<Runtime>::DuplicateOffenceReport
		);
	});
}
