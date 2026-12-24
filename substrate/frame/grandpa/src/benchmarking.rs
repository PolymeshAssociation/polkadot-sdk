// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Benchmarks for the GRANDPA pallet.

use super::*;
use finality_grandpa::{Equivocation as FgEquivocation, Message, Prevote};
use frame_benchmarking::v2::*;
use frame_system::RawOrigin;
use sp_application_crypto::RuntimeAppPublic;
use sp_consensus_grandpa::{AuthoritySignature, Equivocation, EquivocationProof};
use sp_core::H256;

/// Two conflicting prevotes signed by a fresh key of the configured authority scheme.
fn equivocation_proof() -> EquivocationProof<H256, u64> {
	let id = AuthorityId::generate_pair(None);
	let signed_prevote = |id: &AuthorityId, hash: H256| {
		let prevote = Prevote { target_hash: hash, target_number: 10 };
		let payload =
			sp_consensus_grandpa::localized_payload(1, 0, &Message::Prevote(prevote.clone()));
		let signature: AuthoritySignature = id.sign(&payload).expect("keystore signs");
		(prevote, signature)
	};
	let first = signed_prevote(&id, H256::repeat_byte(1));
	let second = signed_prevote(&id, H256::repeat_byte(2));
	EquivocationProof::new(
		0,
		Equivocation::Prevote(FgEquivocation { round_number: 1, identity: id, first, second }),
	)
}

#[benchmarks]
mod benchmarks {
	use super::*;

	#[benchmark]
	fn check_equivocation_proof(x: Linear<0, 1>) {
		let equivocation_proof1 = equivocation_proof();
		let equivocation_proof2 = equivocation_proof1.clone();

		#[block]
		{
			sp_consensus_grandpa::check_equivocation_proof(equivocation_proof1);
		}

		assert!(sp_consensus_grandpa::check_equivocation_proof(equivocation_proof2));
	}

	#[benchmark]
	fn note_stalled() {
		let delay = 1000u32.into();
		let best_finalized_block_number = 1u32.into();

		#[extrinsic_call]
		_(RawOrigin::Root, delay, best_finalized_block_number);

		assert!(Stalled::<T>::get().is_some());
	}

	impl_benchmark_test_suite!(
		Pallet,
		crate::mock::new_test_ext(vec![(1, 1), (2, 1), (3, 1)]),
		crate::mock::Test,
	);
}
