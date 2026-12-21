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

//! Ed25519 + FN-DSA-512 hybrid application crypto (RFC 10073).

use crate::{KeyTypeId, RuntimePublic};

use sp_core::proof_of_possession::NonAggregatable;
pub use sp_core::{
	crypto::{CryptoBytes, SignatureBytes},
	hybrid::ed25519_fn_dsa512::*,
};

mod app {
	crate::app_crypto!(super, crate::KeyTypeId(*b"ef51"));
}

pub use app::{
	Pair as AppPair, ProofOfPossession as AppProofOfPossession, Public as AppPublic,
	Signature as AppSignature,
};

impl RuntimePublic for Public {
	type Signature = Signature;
	type ProofOfPossession = Signature;

	fn all(key_type: KeyTypeId) -> crate::Vec<Self> {
		sp_io::crypto::ed25519_fn_dsa512_public_keys(key_type)
	}

	fn generate_pair(key_type: KeyTypeId, seed: Option<crate::Vec<u8>>) -> Self {
		sp_io::crypto::ed25519_fn_dsa512_generate(key_type, seed)
	}

	fn sign<M: AsRef<[u8]>>(&self, key_type: KeyTypeId, msg: &M) -> Option<Self::Signature> {
		sp_io::crypto::ed25519_fn_dsa512_sign(key_type, self, msg.as_ref())
	}

	/// Verifies both halves over the RFC 10073 message representative: the ed25519 half with
	/// `ed25519_verify`, the FN-DSA half with `fn_dsa512_verify_with_context` and `LABEL`.
	fn verify<M: AsRef<[u8]>>(&self, msg: &M, signature: &Self::Signature) -> bool {
		let m_prime = sp_core::hybrid::message_representative(LABEL, msg.as_ref());
		let public: &[u8] = self.as_ref();
		let signature: &[u8] = signature.as_ref();
		let (Ok(ed_public), Ok(ed_signature)) = (
			sp_core::ed25519::Public::try_from(&public[..32]),
			sp_core::ed25519::Signature::try_from(&signature[..64]),
		) else {
			return false;
		};
		let (Ok(pq_public), Ok(pq_signature)) = (
			sp_core::fn_dsa512::Public::try_from(&public[32..]),
			sp_core::fn_dsa512::Signature::try_from(&signature[64..]),
		) else {
			return false;
		};
		sp_io::crypto::ed25519_verify(&ed_signature, &m_prime, &ed_public) &&
			sp_io::crypto::fn_dsa512_verify_with_context(
				&pq_signature,
				&m_prime,
				LABEL.as_bytes(),
				&pq_public,
			)
	}

	fn generate_proof_of_possession(
		&mut self,
		key_type: KeyTypeId,
		owner: &[u8],
	) -> Option<Self::ProofOfPossession> {
		let proof_of_possession_statement = Pair::proof_of_possession_statement(owner);
		sp_io::crypto::ed25519_fn_dsa512_sign(key_type, self, &proof_of_possession_statement)
	}

	fn verify_proof_of_possession(
		&self,
		owner: &[u8],
		proof_of_possession: &Self::ProofOfPossession,
	) -> bool {
		let proof_of_possession_statement = Pair::proof_of_possession_statement(owner);
		let m_prime =
			sp_core::hybrid::message_representative(LABEL, &proof_of_possession_statement);
		let public: &[u8] = self.as_ref();
		let proof: &[u8] = proof_of_possession.as_ref();
		let (Ok(ed_public), Ok(ed_proof)) = (
			sp_core::ed25519::Public::try_from(&public[..32]),
			sp_core::ed25519::Signature::try_from(&proof[..64]),
		) else {
			return false;
		};
		let (Ok(pq_public), Ok(pq_proof)) = (
			sp_core::fn_dsa512::Public::try_from(&public[32..]),
			sp_core::fn_dsa512::Signature::try_from(&proof[64..]),
		) else {
			return false;
		};
		sp_io::crypto::ed25519_verify(&ed_proof, &m_prime, &ed_public) &&
			sp_io::crypto::fn_dsa512_verify_with_context(
				&pq_proof,
				&m_prime,
				LABEL.as_bytes(),
				&pq_public,
			)
	}

	fn to_raw_vec(&self) -> crate::Vec<u8> {
		sp_core::crypto::ByteArray::to_raw_vec(self)
	}
}
