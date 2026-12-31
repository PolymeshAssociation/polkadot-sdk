// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Offence-report guards. From [`PqPhase::Required`] on, reports wrapped in [`RejectInPqMode`]
//! are rejected and BABE reports need valid PQ seals on both headers.

use crate::{Config, Phase};
use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::traits::KeyOwnerProofSystem;
use scale_info::TypeInfo;
use sp_application_crypto::RuntimeAppPublic;
use sp_consensus_pq_seal::{signing_payload, AuthorityId, PqPhase, ENGINE_ID};
use sp_core::crypto::KeyTypeId;
use sp_runtime::{
	traits::Header as HeaderT, transaction_validity::TransactionValidityError, DigestItem,
};
use sp_session::{GetSessionNumber, GetValidatorCount, MembershipProof};
use sp_staking::offence::OffenceReportSystem;
use sp_std::boxed::Box;

/// Whether offence evidence must carry PQ signatures.
fn pq_evidence_required<T: Config>() -> bool {
	Phase::<T>::get() >= PqPhase::Required
}

/// Rejects offence reports from [`PqPhase::Required`] on, otherwise delegates to `Inner`. A
/// CRQC can forge classical (sr25519, ed25519, ECDSA) equivocation evidence, so a report that
/// carries no PQ signature could get an honest validator slashed.
pub struct RejectInPqMode<T, Inner>(sp_std::marker::PhantomData<(T, Inner)>);

impl<T: Config, Reporter, Evidence, Inner> OffenceReportSystem<Reporter, Evidence>
	for RejectInPqMode<T, Inner>
where
	Inner: OffenceReportSystem<Reporter, Evidence>,
{
	type Longevity = Inner::Longevity;

	fn publish_evidence(evidence: Evidence) -> Result<(), ()> {
		if pq_evidence_required::<T>() {
			return Err(());
		}
		Inner::publish_evidence(evidence)
	}

	fn check_evidence(evidence: Evidence) -> Result<(), TransactionValidityError> {
		if pq_evidence_required::<T>() {
			return Err(sp_runtime::transaction_validity::InvalidTransaction::Call.into());
		}
		Inner::check_evidence(evidence)
	}

	fn process_evidence(
		reporter: Reporter,
		evidence: Evidence,
	) -> Result<(), sp_runtime::DispatchError> {
		if pq_evidence_required::<T>() {
			return Err(sp_runtime::DispatchError::Other(
				"offence reports need PQ evidence in this seal phase",
			));
		}
		Inner::process_evidence(reporter, evidence)
	}
}

/// A BABE key-ownership proof paired with the offender's `pqsl` key and its membership proof.
#[derive(Clone, Debug, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct PqKeyOwnerProof {
	/// Membership proof for the BABE key.
	pub babe: MembershipProof,
	/// The offender's PQ seal key.
	pub pq_key: Box<AuthorityId>,
	/// Membership proof for the PQ seal key.
	pub pq: MembershipProof,
}

impl GetSessionNumber for PqKeyOwnerProof {
	fn session(&self) -> sp_staking::SessionIndex {
		self.babe.session()
	}
}

impl GetValidatorCount for PqKeyOwnerProof {
	fn validator_count(&self) -> u32 {
		self.babe.validator_count()
	}
}

/// Wraps a historical key-owner-proof system to prove both the BABE and the `pqsl` key.
pub struct PqKeyOwnerProofSystem<P>(sp_std::marker::PhantomData<P>);

impl<P> KeyOwnerProofSystem<(KeyTypeId, sp_consensus_babe::AuthorityId)>
	for PqKeyOwnerProofSystem<P>
where
	P: KeyOwnerProofSystem<(KeyTypeId, sp_consensus_babe::AuthorityId), Proof = MembershipProof>
		+ KeyOwnerProofSystem<
			(KeyTypeId, AuthorityId),
			Proof = MembershipProof,
			IdentificationTuple = <P as KeyOwnerProofSystem<(
				KeyTypeId,
				sp_consensus_babe::AuthorityId,
			)>>::IdentificationTuple,
		>,
	<P as KeyOwnerProofSystem<(KeyTypeId, sp_consensus_babe::AuthorityId)>>::IdentificationTuple:
		PartialEq,
{
	type Proof = PqKeyOwnerProof;
	type IdentificationTuple = <P as KeyOwnerProofSystem<(
		KeyTypeId,
		sp_consensus_babe::AuthorityId,
	)>>::IdentificationTuple;

	/// Callers build a proof with `prove_with_pq`, which supplies the offender's seal key.
	fn prove(_key: (KeyTypeId, sp_consensus_babe::AuthorityId)) -> Option<Self::Proof> {
		None
	}

	fn check_proof(
		key: (KeyTypeId, sp_consensus_babe::AuthorityId),
		proof: Self::Proof,
	) -> Option<Self::IdentificationTuple> {
		// Both keys must belong to one validator in one session. Otherwise a reporter could pair
		// the offender's BABE key with another validator's seal key, or one from another session,
		// and the PQ check would run against a key the offender never sealed with.
		if proof.babe.session() != proof.pq.session() {
			return None;
		}
		let babe_id = P::check_proof((sp_consensus_babe::KEY_TYPE, key.1), proof.babe)?;
		let pq_id = P::check_proof((sp_consensus_pq_seal::KEY_TYPE, *proof.pq_key), proof.pq)?;
		if babe_id == pq_id {
			Some(babe_id)
		} else {
			None
		}
	}
}

impl<P> PqKeyOwnerProofSystem<P>
where
	P: KeyOwnerProofSystem<(KeyTypeId, sp_consensus_babe::AuthorityId), Proof = MembershipProof>
		+ KeyOwnerProofSystem<(KeyTypeId, AuthorityId), Proof = MembershipProof>,
{
	/// Build a proof from a BABE key and its validator's PQ seal key.
	pub fn prove_with_pq(
		babe: sp_consensus_babe::AuthorityId,
		pq_key: AuthorityId,
	) -> Option<PqKeyOwnerProof> {
		let babe_proof = P::prove((sp_consensus_babe::KEY_TYPE, babe))?;
		let pq_proof = P::prove((sp_consensus_pq_seal::KEY_TYPE, pq_key.clone()))?;
		Some(PqKeyOwnerProof { babe: babe_proof, pq_key: Box::new(pq_key), pq: pq_proof })
	}
}

/// Verify the `pqsl` seal in `header`: pop the BABE seal, then the `pqsl` seal immediately before
/// it, and verify over `signing_payload(header.hash())`. Returns the pre-seal hash on success, so
/// callers can reject two headers whose unsigned content is identical.
pub fn check_pq_sealed<H: HeaderT + Clone>(header: &H, key: &AuthorityId) -> Option<H::Hash> {
	let mut logs = header.digest().logs().to_vec();
	if !matches!(logs.pop(), Some(DigestItem::Seal(id, _)) if id == sp_consensus_babe::BABE_ENGINE_ID)
	{
		return None;
	}
	let Some(DigestItem::Seal(id, raw)) = logs.pop() else {
		return None;
	};
	if id != ENGINE_ID {
		return None;
	}
	let Ok(signature) = sp_consensus_pq_seal::AuthoritySignature::try_from(&raw[..]) else {
		return None;
	};
	// The seal signs the pre-seal hash: strip both seals before hashing.
	let mut pre_seal = header.clone();
	pre_seal.digest_mut().logs.truncate(logs.len());
	let pre_hash = pre_seal.hash();
	if key.verify(&signing_payload(pre_hash.as_ref()), &signature) {
		Some(pre_hash)
	} else {
		None
	}
}

/// BABE equivocation reports require valid PQ seals on both headers from [`PqPhase::Required`] on.
/// Below it reports are delegated unchanged.
pub struct PqBabeEquivocationReportSystem<T, Inner>(sp_std::marker::PhantomData<(T, Inner)>);

impl<T, Inner>
	OffenceReportSystem<
		Option<T::AccountId>,
		(
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	> for PqBabeEquivocationReportSystem<T, Inner>
where
	T: Config + frame_system::Config,
	Inner: OffenceReportSystem<
		Option<T::AccountId>,
		(
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	>,
{
	type Longevity = Inner::Longevity;

	fn publish_evidence(
		evidence: (
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	) -> Result<(), ()> {
		if pq_evidence_required::<T>() && !Self::check_pq(&evidence) {
			return Err(());
		}
		Inner::publish_evidence(evidence)
	}

	fn check_evidence(
		evidence: (
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	) -> Result<(), TransactionValidityError> {
		if pq_evidence_required::<T>() && !Self::check_pq(&evidence) {
			return Err(sp_runtime::transaction_validity::InvalidTransaction::Call.into());
		}
		Inner::check_evidence(evidence)
	}

	fn process_evidence(
		reporter: Option<T::AccountId>,
		evidence: (
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	) -> Result<(), sp_runtime::DispatchError> {
		if pq_evidence_required::<T>() && !Self::check_pq(&evidence) {
			return Err(sp_runtime::DispatchError::Other("invalid PQ seal on BABE equivocation"));
		}
		Inner::process_evidence(reporter, evidence)
	}
}

impl<T, Inner> PqBabeEquivocationReportSystem<T, Inner>
where
	T: Config + frame_system::Config,
{
	fn check_pq(
		evidence: &(
			sp_consensus_babe::EquivocationProof<
				<<T as frame_system::Config>::Block as sp_runtime::traits::HeaderProvider>::HeaderT,
			>,
			PqKeyOwnerProof,
		),
	) -> bool {
		let key = &evidence.1.pq_key;
		let (Some(first), Some(second)) = (
			check_pq_sealed(&evidence.0.first_header, key),
			check_pq_sealed(&evidence.0.second_header, key),
		) else {
			return false;
		};
		// A quantum attacker can re-sign a genuine block's sr25519 seal: full hashes differ but
		// the unsigned content is the same. Two headers for the same slot must differ before
		// sealing, not only after.
		first != second
	}
}
