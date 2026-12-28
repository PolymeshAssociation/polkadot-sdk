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

//! Benchmarks for the PQ seal pallet.

use super::*;
use frame_benchmarking::v2::*;
use frame_system::pallet_prelude::HeaderFor;
use sp_application_crypto::RuntimeAppPublic;
use sp_runtime::{traits::Header as _, Digest, DigestItem};
use sp_std::vec;

/// Size of a BABE primary pre-digest with its VRF signature.
const BABE_PRE_DIGEST_LEN: usize = 109;

/// A header with a BABE pre-digest of `salt` bytes, then a PQ seal by `key`, then a BABE seal.
fn sealed_header<T: frame_system::Config>(key: &AuthorityId, salt: u8) -> HeaderFor<T> {
	let pre_digest =
		DigestItem::PreRuntime(sp_consensus_babe::BABE_ENGINE_ID, vec![salt; BABE_PRE_DIGEST_LEN]);
	let mut header = HeaderFor::<T>::new(
		1u32.into(),
		Default::default(),
		Default::default(),
		Default::default(),
		Digest { logs: vec![pre_digest] },
	);
	let payload = seal::signing_payload(header.hash().as_ref());
	let signature = key.sign(&payload).expect("keystore signs");
	let logs = &mut header.digest_mut().logs;
	logs.push(DigestItem::Seal(seal::ENGINE_ID, AsRef::<[u8]>::as_ref(&signature).to_vec()));
	logs.push(DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64]));
	header
}

#[benchmarks]
mod benchmarks {
	use super::*;

	/// The PQ part of a BABE equivocation report: `check_pq_sealed` on both headers.
	#[benchmark]
	fn check_equivocation_pq_seals() {
		let key = AuthorityId::generate_pair(None);
		let first = sealed_header::<T>(&key, 1);
		let second = sealed_header::<T>(&key, 2);
		let checked;

		#[block]
		{
			checked = (
				equivocation::check_pq_sealed(&first, &key),
				equivocation::check_pq_sealed(&second, &key),
			);
		}

		assert!(matches!(checked, (Some(a), Some(b)) if a != b));
	}

	impl_benchmark_test_suite!(Pallet, crate::tests::new_bench_ext(), crate::tests::Test);
}
