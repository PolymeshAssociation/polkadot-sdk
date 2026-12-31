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

//! Post-quantum GRANDPA: an ML-DSA-65 key per authority beside its ed25519 key, the digest that
//! announces the keys and phase of an authority set, the message the key co-signs for a vote, the
//! justification of those signatures, and equivocation proofs that carry them.

use crate::{Equivocation, EquivocationProof, OpaqueKeyOwnershipProof, RoundNumber, SetId};
use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode};
use scale_info::TypeInfo;
use sp_core::crypto::KeyTypeId;
use sp_runtime::{traits::NumberFor, ConsensusEngineId};

pub use sp_consensus_pq_seal::PqPhase;

/// The key type of the post-quantum GRANDPA key.
pub const KEY_TYPE: KeyTypeId = KeyTypeId(*b"grpq");

/// The `ConsensusEngineId` of [`PqSetChange`] digests.
pub const ENGINE_ID: ConsensusEngineId = *b"FRNQ";

/// Domain tag prefixed to the localized vote payload before the post-quantum signature.
pub const SIGNING_TAG: &[u8] = b"substrate:grandpa-pq";

mod app {
	use sp_application_crypto::{app_crypto, ml_dsa65};
	app_crypto!(ml_dsa65, super::KEY_TYPE);
}

sp_application_crypto::with_pair! {
	/// A post-quantum GRANDPA key pair.
	pub type AuthorityPair = app::Pair;
}

/// A post-quantum GRANDPA key.
pub type AuthorityId = app::Public;

/// A post-quantum GRANDPA signature.
pub type AuthoritySignature = app::Signature;

/// The post-quantum keys and phase of authority set `set_id`, in the order of the set's authority
/// list. Deposited under [`ENGINE_ID`] in every block that signals a change to the set.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct PqSetChange {
	pub set_id: SetId,
	pub authorities: Vec<AuthorityId>,
	pub phase: PqPhase,
}

/// The message the post-quantum key signs for `message` in round `round` of set `set_id`.
pub fn signing_payload<E: Encode>(round: RoundNumber, set_id: SetId, message: &E) -> Vec<u8> {
	[SIGNING_TAG, &crate::localized_payload(round, set_id, message)].concat()
}

/// The post-quantum co-signature of `message` by authority `index` of set `set_id` in round
/// `round`, gossiped beside the ed25519-signed vote.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct PqVote<H, N> {
	pub round: RoundNumber,
	pub set_id: SetId,
	pub index: u32,
	pub message: finality_grandpa::Message<H, N>,
	pub signature: AuthoritySignature,
}

impl<H: Encode, N: Encode> PqVote<H, N> {
	/// Whether the signature verifies against `key`.
	pub fn verify(&self, key: &AuthorityId) -> bool {
		use sp_application_crypto::RuntimeAppPublic;
		key.verify(&signing_payload(self.round, self.set_id, &self.message), &self.signature)
	}
}

/// The post-quantum part of a GRANDPA justification, stored under [`ENGINE_ID`] beside the
/// `FRNK` justification it accompanies: the signature of each precommit of its commit, in the
/// order of the commit.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
#[cfg_attr(feature = "std", derive(Debug))]
pub struct PqJustification {
	pub signatures: Vec<AuthoritySignature>,
}

/// Whether `pq_justification` holds the post-quantum signature of each precommit of
/// `justification` in set `set_id`, under the key `key_of` gives for the precommit's voter.
pub fn verify_justification<'a, Header, F>(
	set_id: SetId,
	key_of: F,
	justification: &crate::GrandpaJustification<Header>,
	pq_justification: &PqJustification,
) -> bool
where
	Header: sp_runtime::traits::Header,
	F: Fn(&crate::AuthorityId) -> Option<&'a AuthorityId>,
{
	use sp_application_crypto::RuntimeAppPublic;
	let precommits = &justification.commit.precommits;
	precommits.len() == pq_justification.signatures.len() &&
		precommits.iter().zip(&pq_justification.signatures).all(|(signed, signature)| {
			let message = finality_grandpa::Message::Precommit(signed.precommit.clone());
			key_of(&signed.id).is_some_and(|key| {
				key.verify(&signing_payload(justification.round, set_id, &message), signature)
			})
		})
}

/// [`verify_justification`] for set `set_id` with classical keys `authorities` and post-quantum
/// keys `pq_authorities`, which list the set's authorities in one order.
pub fn verify_justification_for_set<Header: sp_runtime::traits::Header>(
	set_id: SetId,
	authorities: &[(crate::AuthorityId, crate::AuthorityWeight)],
	pq_authorities: &[AuthorityId],
	justification: &crate::GrandpaJustification<Header>,
	pq_justification: &PqJustification,
) -> bool {
	authorities.len() == pq_authorities.len() &&
		verify_justification(
			set_id,
			|id| {
				let index = authorities.iter().position(|(authority, _)| authority == id)?;
				pq_authorities.get(index)
			},
			justification,
			pq_justification,
		)
}

/// A GRANDPA equivocation with the post-quantum signature of each of its two votes.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct PqEquivocationProof<H, N> {
	pub set_id: SetId,
	pub equivocation: Equivocation<H, N>,
	pub first_signature: AuthoritySignature,
	pub second_signature: AuthoritySignature,
}

impl<H: Clone, N: Clone> PqEquivocationProof<H, N> {
	pub fn round(&self) -> RoundNumber {
		self.equivocation.round_number()
	}

	pub fn offender(&self) -> &crate::AuthorityId {
		self.equivocation.offender()
	}

	/// The equivocation with its ed25519 signatures only.
	pub fn classical(&self) -> EquivocationProof<H, N> {
		EquivocationProof::new(self.set_id, self.equivocation.clone())
	}

	/// The two vote messages, first and second.
	pub fn messages(&self) -> (finality_grandpa::Message<H, N>, finality_grandpa::Message<H, N>) {
		equivocation_messages(&self.equivocation)
	}
}

/// The messages of the two votes of `equivocation`, first and second.
pub fn equivocation_messages<H: Clone, N: Clone>(
	equivocation: &Equivocation<H, N>,
) -> (finality_grandpa::Message<H, N>, finality_grandpa::Message<H, N>) {
	use finality_grandpa::Message;
	match equivocation {
		Equivocation::Prevote(e) => {
			(Message::Prevote(e.first.0.clone()), Message::Prevote(e.second.0.clone()))
		},
		Equivocation::Precommit(e) => {
			(Message::Precommit(e.first.0.clone()), Message::Precommit(e.second.0.clone()))
		},
	}
}

/// Whether both votes of `proof` have valid ed25519 signatures, valid post-quantum signatures
/// under `key`, and different targets.
pub fn check_pq_equivocation_proof<H, N>(
	proof: &PqEquivocationProof<H, N>,
	key: &AuthorityId,
) -> bool
where
	H: Clone + Encode + PartialEq,
	N: Clone + Encode + PartialEq,
{
	use sp_application_crypto::RuntimeAppPublic;
	let round = proof.round();
	let (first, second) = proof.messages();
	key.verify(&signing_payload(round, proof.set_id, &first), &proof.first_signature) &&
		key.verify(&signing_payload(round, proof.set_id, &second), &proof.second_signature) &&
		crate::check_equivocation_proof(proof.classical())
}

/// The key an upgrade gives validator `who` before it sets its own. It is `placeholder_public`
/// over [`KEY_TYPE`] and the encoded `who`.
pub fn placeholder(who: &[u8]) -> AuthorityId {
	sp_application_crypto::placeholder_public(&KEY_TYPE.0, who)
}

sp_api::decl_runtime_apis! {
	/// Post-quantum GRANDPA keys and phase.
	pub trait GrandpaPqApi {
		/// The post-quantum keys and phase of the current authority set.
		fn pq_set() -> PqSetChange;

		/// A proof that the holder of GRANDPA key `authority_id` holds it and its post-quantum
		/// key in the current session, for a [`PqEquivocationProof`] of set `set_id`.
		fn generate_pq_key_ownership_proof(
			set_id: SetId,
			authority_id: crate::AuthorityId,
		) -> Option<OpaqueKeyOwnershipProof>;

		/// Submits an unsigned extrinsic reporting `equivocation_proof`, with a key ownership proof
		/// from [`Self::generate_pq_key_ownership_proof`].
		fn submit_report_pq_equivocation_unsigned_extrinsic(
			equivocation_proof: PqEquivocationProof<Block::Hash, NumberFor<Block>>,
			key_owner_proof: OpaqueKeyOwnershipProof,
		) -> Option<()>;
	}
}
