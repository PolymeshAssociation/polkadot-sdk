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

//! Benchmarks for the post-quantum GRANDPA pallet.

use super::*;
use frame_benchmarking::v2::*;
use frame_system::pallet_prelude::BlockNumberFor;
use sp_runtime::{traits::Hash, RuntimeAppPublic};

/// Two prevotes of a new authority in round 1 of set 0, with their ed25519 and post-quantum
/// signatures, and its post-quantum key.
fn equivocation_proof<T: frame_system::Config>(
) -> (PqEquivocationProof<T::Hash, BlockNumberFor<T>>, AuthorityId) {
	let key = sp_consensus_grandpa::AuthorityId::generate_pair(None);
	let pq_key = AuthorityId::generate_pair(None);
	let (round, set_id) = (1, 0);
	let vote = |n: u8| {
		let prevote = finality_grandpa::Prevote {
			target_hash: T::Hashing::hash(&[n]),
			target_number: 1u32.into(),
		};
		let message = finality_grandpa::Message::Prevote(prevote.clone());
		let signature = key
			.sign(&sp_consensus_grandpa::localized_payload(round, set_id, &message))
			.expect("keystore signs");
		let pq_signature = pq_key
			.sign(&pq::signing_payload(round, set_id, &message))
			.expect("keystore signs");
		((prevote, signature), pq_signature)
	};
	let ((first, first_signature), (second, second_signature)) = (vote(1), vote(2));
	let equivocation =
		sp_consensus_grandpa::Equivocation::Prevote(finality_grandpa::Equivocation {
			round_number: round,
			identity: key,
			first,
			second,
		});
	(PqEquivocationProof { set_id, equivocation, first_signature, second_signature }, pq_key)
}

#[benchmarks]
mod benchmarks {
	use super::*;

	/// `check_pq_equivocation_proof` on a valid proof: two ed25519 and two ML-DSA-65
	/// verifications.
	#[benchmark]
	fn check_pq_equivocation_proof() {
		let (proof, pq_key) = equivocation_proof::<T>();
		let checked;

		#[block]
		{
			checked = pq::check_pq_equivocation_proof(&proof, &pq_key);
		}

		assert!(checked);
	}

	impl_benchmark_test_suite!(Pallet, crate::tests::new_bench_ext(), crate::tests::Test);
}
