// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Equivocation reporting under hybrid GRANDPA keys.

use crate::{mock::*, *};
use codec::Decode;
use frame_support::{assert_ok, traits::KeyOwnerProofSystem};
use sp_consensus_grandpa::{AuthorityPair, AuthoritySignature, EquivocationProof};
use sp_core::{Pair as _, H256};

fn authorities() -> AuthorityList {
	vec![(pair("Alice").public(), 1), (pair("Bob").public(), 1), (pair("Charlie").public(), 1)]
}

/// Two prevotes by `key` in round 1 of `set_id`, with byte `flip` of the second signature flipped.
fn prevote_equivocation(
	set_id: SetId,
	key: &AuthorityPair,
	flip: Option<usize>,
) -> EquivocationProof<H256, u64> {
	let signed_prevote = |hash| {
		let prevote = finality_grandpa::Prevote { target_hash: hash, target_number: 10 };
		let msg = finality_grandpa::Message::Prevote(prevote.clone());
		let signature = key.sign(&sp_consensus_grandpa::localized_payload(1, set_id, &msg));
		(prevote, signature)
	};
	let first = signed_prevote(H256::repeat_byte(1));
	let (prevote, mut signature) = signed_prevote(H256::repeat_byte(2));
	if let Some(i) = flip {
		let mut raw = AsRef::<[u8]>::as_ref(&signature).to_vec();
		raw[i] ^= 1;
		signature = AuthoritySignature::decode(&mut &raw[..]).unwrap();
	}
	EquivocationProof::new(
		set_id,
		sp_consensus_grandpa::Equivocation::Prevote(finality_grandpa::Equivocation {
			round_number: 1,
			identity: key.public(),
			first,
			second: (prevote, signature),
		}),
	)
}

fn report(proof: EquivocationProof<H256, u64>, key: &AuthorityPair) -> DispatchResultWithPostInfo {
	let owner = Historical::prove((sp_consensus_grandpa::KEY_TYPE, key.public())).unwrap();
	Grandpa::report_equivocation_unsigned(RuntimeOrigin::none(), Box::new(proof), owner)
}

#[test]
fn hybrid_equivocation_with_both_halves_valid_is_reported() {
	new_test_ext_raw_authorities(authorities()).execute_with(|| {
		start_era(1);
		let key = pair("Alice");
		assert_ok!(report(prevote_equivocation(CurrentSetId::<Test>::get(), &key, None), &key));
	});
}

#[test]
fn hybrid_equivocation_with_a_corrupted_ed25519_half_is_rejected() {
	new_test_ext_raw_authorities(authorities()).execute_with(|| {
		start_era(1);
		let key = pair("Alice");
		let proof = prevote_equivocation(CurrentSetId::<Test>::get(), &key, Some(0));
		assert!(report(proof, &key).is_err());
	});
}

#[test]
fn hybrid_equivocation_with_a_corrupted_pq_half_is_rejected() {
	new_test_ext_raw_authorities(authorities()).execute_with(|| {
		start_era(1);
		let key = pair("Alice");
		let proof = prevote_equivocation(CurrentSetId::<Test>::get(), &key, Some(64));
		assert!(report(proof, &key).is_err());
	});
}

#[test]
fn hybrid_equivocation_with_votes_by_two_authorities_is_rejected() {
	new_test_ext_raw_authorities(authorities()).execute_with(|| {
		start_era(1);
		let (key, other) = (pair("Alice"), pair("Bob"));
		let proof = generate_equivocation_proof(
			CurrentSetId::<Test>::get(),
			(1, H256::repeat_byte(1), 10, &key),
			(1, H256::repeat_byte(2), 10, &other),
		);
		assert!(report(proof, &key).is_err());
	});
}

#[test]
fn hybrid_equivocation_same_round_same_target_is_rejected() {
	new_test_ext_raw_authorities(authorities()).execute_with(|| {
		start_era(1);
		let key = pair("Alice");
		let target = H256::repeat_byte(1);
		let proof = generate_equivocation_proof(
			CurrentSetId::<Test>::get(),
			(1, target, 10, &key),
			(1, target, 10, &key),
		);
		assert!(report(proof, &key).is_err());
	});
}
