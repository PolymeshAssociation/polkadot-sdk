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

//! Equivocation reports. [`RejectInPqMode`] rejects classical reports of sets in
//! [`PqPhase::Required`] or above. [`Call::report_pq_equivocation`] takes reports with the
//! post-quantum signature of both votes in every phase, and records the same `pallet_grandpa`
//! offence as a classical report of that offender, set and round.

use crate::{Call, Config, Error, Pallet, SetIdPhase, LOG_TARGET};
use alloc::boxed::Box;
use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::traits::{Get, KeyOwnerProofSystem};
use frame_system::pallet_prelude::BlockNumberFor;
use pallet_grandpa::{EquivocationOffence, SetIdSession, TimeSlot};
use scale_info::TypeInfo;
use sp_consensus_grandpa::{
	pq::{self, check_pq_equivocation_proof, AuthorityId, PqEquivocationProof, PqPhase},
	EquivocationProof, SetId,
};
use sp_runtime::{
	transaction_validity::{
		InvalidTransaction, TransactionPriority, TransactionSource, TransactionValidity,
		TransactionValidityError, ValidTransaction,
	},
	DispatchError, KeyTypeId,
};
use sp_session::{GetSessionNumber, GetValidatorCount, MembershipProof};
use sp_staking::offence::{OffenceReportSystem, ReportOffence};

type ReportSystem<T> = <T as Config>::EquivocationReportSystem;

/// Whether reports of set `set_id` must carry post-quantum signatures.
fn pq_evidence_required<T: Config>(set_id: SetId) -> bool {
	SetIdPhase::<T>::get(set_id).is_some_and(|phase| phase >= PqPhase::Required)
}

/// Rejects classical GRANDPA reports of sets in [`PqPhase::Required`] or above, otherwise
/// delegates to `Inner`.
pub struct RejectInPqMode<T, Inner>(core::marker::PhantomData<(T, Inner)>);

impl<T, Inner, P>
	OffenceReportSystem<Option<T::AccountId>, (EquivocationProof<T::Hash, BlockNumberFor<T>>, P)>
	for RejectInPqMode<T, Inner>
where
	T: Config,
	Inner: OffenceReportSystem<
		Option<T::AccountId>,
		(EquivocationProof<T::Hash, BlockNumberFor<T>>, P),
	>,
{
	type Longevity = Inner::Longevity;

	fn publish_evidence(
		evidence: (EquivocationProof<T::Hash, BlockNumberFor<T>>, P),
	) -> Result<(), ()> {
		if pq_evidence_required::<T>(evidence.0.set_id()) {
			return Err(());
		}
		Inner::publish_evidence(evidence)
	}

	fn check_evidence(
		evidence: (EquivocationProof<T::Hash, BlockNumberFor<T>>, P),
	) -> Result<(), TransactionValidityError> {
		if pq_evidence_required::<T>(evidence.0.set_id()) {
			return Err(InvalidTransaction::Call.into());
		}
		Inner::check_evidence(evidence)
	}

	fn process_evidence(
		reporter: Option<T::AccountId>,
		evidence: (EquivocationProof<T::Hash, BlockNumberFor<T>>, P),
	) -> Result<(), DispatchError> {
		if pq_evidence_required::<T>(evidence.0.set_id()) {
			return Err(Error::<T>::PqEvidenceRequired.into());
		}
		Inner::process_evidence(reporter, evidence)
	}
}

/// Membership proofs of an offender's GRANDPA key and its post-quantum key in one session.
#[derive(Clone, Debug, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct PqKeyOwnerProof {
	/// Membership proof of the GRANDPA key.
	pub grandpa: MembershipProof,
	/// The offender's post-quantum GRANDPA key.
	pub pq_key: Box<AuthorityId>,
	/// Membership proof of the post-quantum key.
	pub pq: MembershipProof,
}

impl GetSessionNumber for PqKeyOwnerProof {
	fn session(&self) -> sp_staking::SessionIndex {
		self.grandpa.session()
	}
}

impl GetValidatorCount for PqKeyOwnerProof {
	fn validator_count(&self) -> u32 {
		self.grandpa.validator_count()
	}
}

/// Checks a [`PqKeyOwnerProof`] with `P`, which proves single keys. Both keys must belong to the
/// same validator in the same session.
pub struct PqKeyOwnerProofSystem<P>(core::marker::PhantomData<P>);

impl<P> KeyOwnerProofSystem<(KeyTypeId, sp_consensus_grandpa::AuthorityId)>
	for PqKeyOwnerProofSystem<P>
where
	P: KeyOwnerProofSystem<(KeyTypeId, sp_consensus_grandpa::AuthorityId), Proof = MembershipProof>
		+ KeyOwnerProofSystem<
			(KeyTypeId, AuthorityId),
			Proof = MembershipProof,
			IdentificationTuple = <P as KeyOwnerProofSystem<(
				KeyTypeId,
				sp_consensus_grandpa::AuthorityId,
			)>>::IdentificationTuple,
		>,
	<P as KeyOwnerProofSystem<(KeyTypeId, sp_consensus_grandpa::AuthorityId)>>::IdentificationTuple:
		PartialEq,
{
	type Proof = PqKeyOwnerProof;
	type IdentificationTuple = <P as KeyOwnerProofSystem<(
		KeyTypeId,
		sp_consensus_grandpa::AuthorityId,
	)>>::IdentificationTuple;

	/// Callers build a proof with [`PqKeyOwnerProofSystem::prove_with_pq`], which supplies the
	/// post-quantum key.
	fn prove(_key: (KeyTypeId, sp_consensus_grandpa::AuthorityId)) -> Option<Self::Proof> {
		None
	}

	fn check_proof(
		key: (KeyTypeId, sp_consensus_grandpa::AuthorityId),
		proof: Self::Proof,
	) -> Option<Self::IdentificationTuple> {
		if proof.grandpa.session() != proof.pq.session() {
			return None;
		}
		let grandpa_id = P::check_proof(key, proof.grandpa)?;
		let pq_id = P::check_proof((pq::KEY_TYPE, *proof.pq_key), proof.pq)?;
		(grandpa_id == pq_id).then_some(grandpa_id)
	}
}

impl<P> PqKeyOwnerProofSystem<P>
where
	P: KeyOwnerProofSystem<(KeyTypeId, sp_consensus_grandpa::AuthorityId), Proof = MembershipProof>
		+ KeyOwnerProofSystem<(KeyTypeId, AuthorityId), Proof = MembershipProof>,
{
	/// A proof of the GRANDPA key `grandpa` and its holder's post-quantum key `pq_key`.
	pub fn prove_with_pq(
		grandpa: sp_consensus_grandpa::AuthorityId,
		pq_key: AuthorityId,
	) -> Option<PqKeyOwnerProof> {
		let grandpa_proof = P::prove((sp_consensus_grandpa::KEY_TYPE, grandpa))?;
		let pq_proof = P::prove((pq::KEY_TYPE, pq_key.clone()))?;
		Some(PqKeyOwnerProof { grandpa: grandpa_proof, pq_key: Box::new(pq_key), pq: pq_proof })
	}
}

/// Checks [`PqEquivocationProof`]s with key ownership proof system `P` and reports them to `R`
/// as `pallet_grandpa` equivocation offences. Unsigned reports live `L` blocks. Sharing
/// `pallet_grandpa`'s offence type and `TimeSlot` makes a classical and a PQ report of one
/// equivocation the same offence.
pub struct EquivocationReportSystem<T, R, P, L>(core::marker::PhantomData<(T, R, P, L)>);

impl<T, R, P, L>
	OffenceReportSystem<
		Option<T::AccountId>,
		(PqEquivocationProof<T::Hash, BlockNumberFor<T>>, PqKeyOwnerProof),
	> for EquivocationReportSystem<T, R, P, L>
where
	T: Config + pallet_authorship::Config + frame_system::offchain::CreateBare<Call<T>>,
	R: ReportOffence<
		T::AccountId,
		P::IdentificationTuple,
		EquivocationOffence<P::IdentificationTuple>,
	>,
	P: KeyOwnerProofSystem<(KeyTypeId, sp_consensus_grandpa::AuthorityId), Proof = PqKeyOwnerProof>,
	P::IdentificationTuple: Clone,
	L: Get<u64>,
{
	type Longevity = L;

	fn publish_evidence(
		evidence: (PqEquivocationProof<T::Hash, BlockNumberFor<T>>, PqKeyOwnerProof),
	) -> Result<(), ()> {
		use frame_system::offchain::SubmitTransaction;
		let (equivocation_proof, key_owner_proof) = evidence;
		let call = Call::report_pq_equivocation_unsigned {
			equivocation_proof: Box::new(equivocation_proof),
			key_owner_proof,
		};
		let xt = T::create_bare(call.into());
		let res = SubmitTransaction::<T, Call<T>>::submit_transaction(xt);
		match res {
			Ok(_) => log::info!(target: LOG_TARGET, "Submitted post-quantum equivocation report"),
			Err(e) => log::error!(
				target: LOG_TARGET,
				"Error submitting post-quantum equivocation report: {:?}",
				e
			),
		}
		res
	}

	fn check_evidence(
		evidence: (PqEquivocationProof<T::Hash, BlockNumberFor<T>>, PqKeyOwnerProof),
	) -> Result<(), TransactionValidityError> {
		let (equivocation_proof, key_owner_proof) = evidence;
		let key = (sp_consensus_grandpa::KEY_TYPE, equivocation_proof.offender().clone());
		let offender = P::check_proof(key, key_owner_proof).ok_or(InvalidTransaction::BadProof)?;
		let time_slot =
			TimeSlot { set_id: equivocation_proof.set_id, round: equivocation_proof.round() };
		if R::is_known_offence(&[offender], &time_slot) {
			Err(InvalidTransaction::Stale.into())
		} else {
			Ok(())
		}
	}

	fn process_evidence(
		reporter: Option<T::AccountId>,
		evidence: (PqEquivocationProof<T::Hash, BlockNumberFor<T>>, PqKeyOwnerProof),
	) -> Result<(), DispatchError> {
		let (equivocation_proof, key_owner_proof) = evidence;
		let reporter = reporter.or_else(|| pallet_authorship::Pallet::<T>::author());
		let set_id = equivocation_proof.set_id;
		let round = equivocation_proof.round();
		let session_index = key_owner_proof.session();
		let validator_set_count = key_owner_proof.validator_count();

		if !check_pq_equivocation_proof(&equivocation_proof, &key_owner_proof.pq_key) {
			return Err(Error::<T>::InvalidEquivocationProof.into());
		}
		let key = (sp_consensus_grandpa::KEY_TYPE, equivocation_proof.offender().clone());
		let offender =
			P::check_proof(key, key_owner_proof).ok_or(Error::<T>::InvalidKeyOwnershipProof)?;

		// The key ownership proof's session must lie within set `set_id`.
		let previous_set_session = match set_id.checked_sub(1) {
			Some(previous) => {
				Some(SetIdSession::<T>::get(previous).ok_or(Error::<T>::InvalidEquivocationProof)?)
			},
			None => None,
		};
		let set_session =
			SetIdSession::<T>::get(set_id).ok_or(Error::<T>::InvalidEquivocationProof)?;
		if session_index > set_session ||
			previous_set_session.is_some_and(|previous| session_index <= previous)
		{
			return Err(Error::<T>::InvalidEquivocationProof.into());
		}

		let offence = EquivocationOffence {
			time_slot: TimeSlot { set_id, round },
			session_index,
			offender,
			validator_set_count,
		};
		R::report_offence(reporter.into_iter().collect(), offence)
			.map_err(|_| Error::<T>::DuplicateOffenceReport)?;
		Ok(())
	}
}

impl<T: Config> Pallet<T> {
	/// Accepts [`Call::report_pq_equivocation_unsigned`] from the local node or a block only.
	pub fn validate_unsigned(source: TransactionSource, call: &Call<T>) -> TransactionValidity {
		let Call::report_pq_equivocation_unsigned { equivocation_proof, key_owner_proof } = call
		else {
			return InvalidTransaction::Call.into();
		};
		// As in `pallet_grandpa`. The report is unsigned and free, and checking it costs two
		// membership proofs and two ML-DSA verifications, so only the node that saw the
		// equivocation submits it, and it is not gossiped.
		if !matches!(source, TransactionSource::Local | TransactionSource::InBlock) {
			log::warn!(
				target: LOG_TARGET,
				"rejecting unsigned post-quantum equivocation report because it is not local/in-block."
			);
			return InvalidTransaction::Call.into();
		}
		ReportSystem::<T>::check_evidence((
			(**equivocation_proof).clone(),
			key_owner_proof.clone(),
		))?;
		let longevity = <ReportSystem<T> as OffenceReportSystem<_, _>>::Longevity::get();
		ValidTransaction::with_tag_prefix("GrandpaPqEquivocation")
			.priority(TransactionPriority::MAX)
			.and_provides((
				equivocation_proof.offender().clone(),
				equivocation_proof.set_id,
				equivocation_proof.round(),
			))
			.longevity(longevity)
			.propagate(false)
			.build()
	}

	pub fn pre_dispatch(call: &Call<T>) -> Result<(), TransactionValidityError> {
		let Call::report_pq_equivocation_unsigned { equivocation_proof, key_owner_proof } = call
		else {
			return Err(InvalidTransaction::Call.into());
		};
		ReportSystem::<T>::check_evidence(((**equivocation_proof).clone(), key_owner_proof.clone()))
	}

	/// Submits [`Call::report_pq_equivocation_unsigned`] through the offchain transaction pool.
	pub fn submit_unsigned_pq_equivocation_report(
		equivocation_proof: PqEquivocationProof<T::Hash, BlockNumberFor<T>>,
		key_owner_proof: PqKeyOwnerProof,
	) -> Option<()> {
		ReportSystem::<T>::publish_evidence((equivocation_proof, key_owner_proof)).ok()
	}
}
