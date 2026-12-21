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

//! Primitives for the post-quantum block seal: an application key type and the runtime API the
//! client uses to find a block author's seal key.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use sp_core::crypto::KeyTypeId;

/// The key type of the PQ block seal.
pub const KEY_TYPE: KeyTypeId = KeyTypeId(*b"pqsl");

/// The `ConsensusEngineId` of the seal digest item.
pub const ENGINE_ID: sp_runtime::ConsensusEngineId = *b"pqsl";

/// Domain tag prefixed to the pre-seal header hash before signing.
pub const SIGNING_TAG: &[u8] = b"substrate:pq-seal";

/// The message an authority signs for the header with pre-seal hash `pre_hash`.
pub fn signing_payload(pre_hash: &[u8]) -> sp_std::vec::Vec<u8> {
	[SIGNING_TAG, pre_hash].concat()
}

#[cfg(not(feature = "fn-dsa"))]
mod seal_app {
	use sp_application_crypto::ml_dsa65;
	sp_application_crypto::app_crypto!(ml_dsa65, crate::KEY_TYPE);
}

#[cfg(feature = "fn-dsa")]
mod seal_app {
	use sp_application_crypto::fn_dsa512;
	sp_application_crypto::app_crypto!(fn_dsa512, crate::KEY_TYPE);
}

sp_application_crypto::with_pair! {
	/// A PQ seal key pair.
	pub type AuthorityPair = seal_app::Pair;
}

/// The public key of a PQ seal authority.
pub type AuthorityId = seal_app::Public;

/// A PQ seal signature.
pub type AuthoritySignature = seal_app::Signature;

sp_api::decl_runtime_apis! {
	/// PQ block seal keys.
	pub trait PqSealApi {
		/// Seal key of the BABE authority `authority_index` for a block at `slot` built on the
		/// block this is called at.
		fn seal_key(slot: u64, authority_index: u32) -> Option<AuthorityId>;
		/// Whether blocks without a valid seal are rejected.
		fn seal_required() -> bool;
	}
}
