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

//! Post-quantum GRANDPA keys and the phase of each authority set.
//!
//! Holds each session validator's `grpq` key in the order `pallet_grandpa` receives the
//! validators, so an authority index of a GRANDPA set also indexes these keys. In every block in
//! which `pallet_grandpa` schedules a change, it deposits a [`PqSetChange`] digest with the keys
//! and phase of the new set. [`Pallet::set_phase`] and [`Pallet::force_phase`] schedule a change
//! with the current authorities to move the phase. [`Pallet::report_pq_equivocation`] takes
//! equivocation reports with the post-quantum signature of both votes; [`RejectInPqMode`] refuses
//! classical ones for sets in [`PqPhase::Required`] or above.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use equivocation::{
	EquivocationReportSystem, PqKeyOwnerProof, PqKeyOwnerProofSystem, RejectInPqMode,
};
pub use pallet::*;
pub use sp_consensus_grandpa::pq::{AuthorityId, PqEquivocationProof, PqPhase, PqSetChange};

use alloc::{boxed::Box, vec::Vec};
use codec::Encode;
use frame_support::{
	traits::{Get, OneSessionHandler},
	weights::Weight,
};
use sp_consensus_grandpa::{pq, SetId};
use sp_runtime::{traits::Zero, DigestItem};
use sp_session::GetValidatorCount;
use sp_staking::offence::OffenceReportSystem;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
pub mod equivocation;
#[cfg(test)]
mod tests;

const LOG_TARGET: &str = "runtime::grandpa-pq";

#[frame_support::pallet]
pub mod pallet {
	use super::*;
	use frame_support::pallet_prelude::*;
	use frame_system::pallet_prelude::*;

	#[pallet::pallet]
	#[pallet::without_storage_info]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config:
		frame_system::Config + pallet_grandpa::Config + pallet_session::Config
	{
		/// Origin allowed to change the phase.
		type AdminOrigin: EnsureOrigin<Self::RuntimeOrigin>;

		/// Checks and reports [`PqEquivocationProof`]s.
		type EquivocationReportSystem: OffenceReportSystem<
			Option<Self::AccountId>,
			(PqEquivocationProof<Self::Hash, BlockNumberFor<Self>>, PqKeyOwnerProof),
		>;

		/// Weights of the report calls.
		type WeightInfo: WeightInfo;
	}

	/// The `grpq` keys of the latest session's validators.
	#[pallet::storage]
	pub type SessionKeys<T: Config> = StorageValue<_, Vec<AuthorityId>, ValueQuery>;

	/// Number of [`pq::placeholder`] keys among the current and queued `grpq` keys.
	#[pallet::storage]
	pub type PlaceholderKeys<T: Config> = StorageValue<_, u32, ValueQuery>;

	/// The keys and phase of the GRANDPA set the runtime has enacted.
	#[pallet::storage]
	pub type CurrentSet<T: Config> = StorageValue<_, PqSetChange, OptionQuery>;

	/// A signaled set and the block it is enacted at.
	#[pallet::storage]
	pub type PendingSet<T: Config> = StorageValue<_, (BlockNumberFor<T>, PqSetChange), OptionQuery>;

	/// The id of the last set a [`PqSetChange`] was deposited for.
	#[pallet::storage]
	pub type LastSignaledSet<T: Config> = StorageValue<_, SetId, ValueQuery>;

	/// The phase for the next signaled set, set by [`Pallet::set_phase`] and
	/// [`Pallet::force_phase`].
	#[pallet::storage]
	pub type NextPhase<T: Config> = StorageValue<_, PqPhase, OptionQuery>;

	/// The phase of each recent set, kept as long as `pallet_grandpa::SetIdSession`.
	#[pallet::storage]
	pub type SetIdPhase<T: Config> = StorageMap<_, Twox64Concat, SetId, PqPhase, OptionQuery>;

	#[pallet::genesis_config]
	#[derive(frame_support::DefaultNoBound)]
	pub struct GenesisConfig<T: Config> {
		pub phase: PqPhase,
		#[serde(skip)]
		pub _config: core::marker::PhantomData<T>,
	}

	#[pallet::genesis_build]
	impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
		fn build(&self) {
			SetIdPhase::<T>::insert(0, self.phase);
			// `pallet_session`'s genesis may already have called `on_genesis_session`, which
			// writes set 0 with its authorities and phase `Off`.
			CurrentSet::<T>::mutate(|set| match set {
				Some(set) => set.phase = self.phase,
				None => {
					*set = Some(PqSetChange {
						set_id: 0,
						authorities: SessionKeys::<T>::get(),
						phase: self.phase,
					})
				},
			});
		}
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// A change to set `set_id` with `phase` was scheduled.
		PhaseScheduled { set_id: SetId, phase: PqPhase },
	}

	#[pallet::error]
	pub enum Error<T> {
		/// A current or queued validator still has its placeholder `grpq` key.
		PlaceholderKeys,
		/// The set is in [`PqPhase::Required`] or above, so its reports need post-quantum
		/// signatures.
		PqEvidenceRequired,
		/// An equivocation proof with a signature that does not verify, equal targets, or a set
		/// whose sessions are unknown.
		InvalidEquivocationProof,
		/// A key ownership proof that does not prove both keys of one validator.
		InvalidKeyOwnershipProof,
		/// The offence was already reported.
		DuplicateOffenceReport,
	}

	#[pallet::hooks]
	impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
		/// Charges the weight of `on_finalize`, which cannot return one.
		fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
			T::DbWeight::get().reads_writes(5, 4)
		}

		fn on_finalize(n: BlockNumberFor<T>) {
			// Enact first: a change signaled in this block may replace `PendingSet`, which still
			// holds a set due at `n`.
			Self::enact_pending(n);
			Self::signal_new_set(n);
		}

		/// On a chain that adds this pallet by upgrade, starts [`LastSignaledSet`] at
		/// `pallet_grandpa`'s current set, so the next deposited [`PqSetChange`] is that of the
		/// next GRANDPA change.
		fn on_runtime_upgrade() -> Weight {
			if CurrentSet::<T>::exists() || LastSignaledSet::<T>::exists() {
				return T::DbWeight::get().reads(2);
			}
			LastSignaledSet::<T>::put(pallet_grandpa::CurrentSetId::<T>::get());
			T::DbWeight::get().reads_writes(3, 1)
		}
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Schedules a standard change to the current authorities, whose set gets `phase`.
		/// [`PqPhase::Required`] needs every current and queued `grpq` key to be a real one.
		#[pallet::call_index(0)]
		#[pallet::weight(T::DbWeight::get().reads_writes(6, 6))]
		pub fn set_phase(origin: OriginFor<T>, phase: PqPhase) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			Self::schedule(phase, Zero::zero(), None)
		}

		/// Schedules a forced change to the current authorities, applied `delay` blocks after
		/// this one with `best_finalized` as the median last finalized block, whose set gets
		/// `phase`. For a set whose finality has stalled.
		#[pallet::call_index(1)]
		#[pallet::weight(T::DbWeight::get().reads_writes(6, 6))]
		pub fn force_phase(
			origin: OriginFor<T>,
			phase: PqPhase,
			delay: BlockNumberFor<T>,
			best_finalized: BlockNumberFor<T>,
		) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			Self::schedule(phase, delay, Some(best_finalized))
		}

		/// Reports an equivocation whose votes carry their post-quantum signatures, checked
		/// against both keys of the offender. The fee is waived for a valid report.
		#[pallet::call_index(2)]
		#[pallet::weight(<T as Config>::WeightInfo::report_pq_equivocation(
			key_owner_proof.validator_count(),
			<T as pallet_grandpa::Config>::MaxNominators::get(),
		))]
		pub fn report_pq_equivocation(
			origin: OriginFor<T>,
			equivocation_proof: Box<PqEquivocationProof<T::Hash, BlockNumberFor<T>>>,
			key_owner_proof: PqKeyOwnerProof,
		) -> DispatchResultWithPostInfo {
			let reporter = ensure_signed(origin)?;
			<T as Config>::EquivocationReportSystem::process_evidence(
				Some(reporter),
				(*equivocation_proof, key_owner_proof),
			)?;
			Ok(Pays::No.into())
		}

		/// [`Pallet::report_pq_equivocation`], unsigned, as the local node of a block author
		/// submits it. The block author is the reporter.
		#[pallet::call_index(3)]
		#[pallet::weight(<T as Config>::WeightInfo::report_pq_equivocation(
			key_owner_proof.validator_count(),
			<T as pallet_grandpa::Config>::MaxNominators::get(),
		))]
		pub fn report_pq_equivocation_unsigned(
			origin: OriginFor<T>,
			equivocation_proof: Box<PqEquivocationProof<T::Hash, BlockNumberFor<T>>>,
			key_owner_proof: PqKeyOwnerProof,
		) -> DispatchResultWithPostInfo {
			ensure_none(origin)?;
			<T as Config>::EquivocationReportSystem::process_evidence(
				None,
				(*equivocation_proof, key_owner_proof),
			)?;
			Ok(Pays::No.into())
		}
	}

	#[pallet::validate_unsigned]
	impl<T: Config> ValidateUnsigned for Pallet<T> {
		type Call = Call<T>;

		fn validate_unsigned(source: TransactionSource, call: &Self::Call) -> TransactionValidity {
			Self::validate_unsigned(source, call)
		}

		fn pre_dispatch(call: &Self::Call) -> Result<(), TransactionValidityError> {
			Self::pre_dispatch(call)
		}
	}
}

/// Weights of [`Pallet::report_pq_equivocation`].
pub trait WeightInfo {
	/// [`pq::check_pq_equivocation_proof`]: two ed25519 and two ML-DSA-65 verifications.
	fn check_pq_equivocation_proof() -> Weight;

	/// `pallet_grandpa`'s classical report, a second membership proof, and
	/// [`Self::check_pq_equivocation_proof`]. The membership proof term copies `pallet_grandpa`'s
	/// default weights, including its floor of 100 validators.
	fn report_pq_equivocation(validator_count: u32, max_nominators_per_validator: u32) -> Weight {
		use frame_support::weights::constants::{
			RocksDbWeight, WEIGHT_REF_TIME_PER_MICROS, WEIGHT_REF_TIME_PER_NANOS,
		};
		let membership_proof = Weight::from_parts(35 * WEIGHT_REF_TIME_PER_MICROS, 0)
			.saturating_add(
				Weight::from_parts(175 * WEIGHT_REF_TIME_PER_NANOS, 0)
					.saturating_mul(validator_count.max(100) as u64),
			)
			.saturating_add(RocksDbWeight::get().reads(5));
		<() as pallet_grandpa::WeightInfo>::report_equivocation(
			validator_count,
			max_nominators_per_validator,
		)
		.saturating_add(membership_proof)
		.saturating_add(Self::check_pq_equivocation_proof())
	}
}

/// [`WeightInfo::check_pq_equivocation_proof`] for `()`, in picoseconds.
const CHECK_PQ_EQUIVOCATION_PROOF_REF_TIME: u64 = 146_000_000;

impl WeightInfo for () {
	/// Measured on an Apple M3 Max, `-s 100 -r 5`, Polymesh develop runtime.
	fn check_pq_equivocation_proof() -> Weight {
		Weight::from_parts(CHECK_PQ_EQUIVOCATION_PROOF_REF_TIME, 0)
	}
}

impl<T: Config> Pallet<T> {
	/// The keys and phase of the set the runtime has enacted.
	pub fn pq_set() -> PqSetChange {
		CurrentSet::<T>::get().unwrap_or(PqSetChange {
			set_id: 0,
			authorities: Vec::new(),
			phase: PqPhase::Off,
		})
	}

	/// The phase of the latest signaled set.
	fn latest_phase() -> PqPhase {
		SetIdPhase::<T>::get(LastSignaledSet::<T>::get()).unwrap_or(Self::pq_set().phase)
	}

	fn schedule(
		phase: PqPhase,
		delay: frame_system::pallet_prelude::BlockNumberFor<T>,
		forced: Option<frame_system::pallet_prelude::BlockNumberFor<T>>,
	) -> frame_support::dispatch::DispatchResult {
		// A placeholder `grpq` key has no secret. Under `Required` its holder's votes carry no
		// valid PQ signature and count as absent, so enough of them stall finality. The count
		// covers the current and queued validators. Lowering the phase is never refused.
		frame_support::ensure!(
			phase < PqPhase::Required || PlaceholderKeys::<T>::get() == 0,
			Error::<T>::PlaceholderKeys
		);
		// A phase holds for a whole set, so a new phase needs a new set. The change keeps the
		// current voters and only starts the set that [`Self::signal_new_set`] gives the phase.
		let authorities = pallet_grandpa::Pallet::<T>::grandpa_authorities();
		pallet_grandpa::Pallet::<T>::schedule_change_now(authorities, delay, forced)?;
		NextPhase::<T>::put(phase);
		let set_id = pallet_grandpa::CurrentSetId::<T>::get();
		Self::deposit_event(Event::PhaseScheduled { set_id, phase });
		Ok(())
	}

	fn enact_pending(n: frame_system::pallet_prelude::BlockNumberFor<T>) {
		if let Some((enact_at, set)) = PendingSet::<T>::get() {
			if enact_at <= n {
				CurrentSet::<T>::put(set);
				PendingSet::<T>::kill();
			}
		}
	}

	/// Deposits a [`PqSetChange`] when `pallet_grandpa` scheduled a change in block `n`, which
	/// it does in a session rotation or a call, both before `on_finalize`.
	fn signal_new_set(n: frame_system::pallet_prelude::BlockNumberFor<T>) {
		let set_id = pallet_grandpa::CurrentSetId::<T>::get();
		if set_id == LastSignaledSet::<T>::get() {
			return;
		}
		let phase = NextPhase::<T>::take().unwrap_or_else(Self::latest_phase);
		let change = PqSetChange { set_id, authorities: SessionKeys::<T>::get(), phase };
		frame_system::Pallet::<T>::deposit_log(DigestItem::Consensus(
			pq::ENGINE_ID,
			change.encode(),
		));
		LastSignaledSet::<T>::put(set_id);
		SetIdPhase::<T>::insert(set_id, phase);
		let max = <T as pallet_grandpa::Config>::MaxSetIdSessionEntries::get().max(1);
		if set_id >= max {
			SetIdPhase::<T>::remove(set_id - max);
		}
		// A change with delay 0 is enacted in this block, and `pallet_grandpa` may already have
		// removed it.
		let delay = pallet_grandpa::PendingChange::<T>::get()
			.filter(|pending| pending.scheduled_at == n)
			.map_or_else(Zero::zero, |pending| pending.delay);
		if delay.is_zero() {
			CurrentSet::<T>::put(change);
		} else {
			PendingSet::<T>::put((n + delay, change));
		}
	}

	/// The keys of `validators`, and how many of them are placeholders.
	fn keys_and_placeholders<'a, I>(validators: I) -> (Vec<AuthorityId>, u32)
	where
		I: Iterator<Item = (&'a T::AccountId, AuthorityId)>,
		T::AccountId: 'a,
	{
		let mut placeholders = 0u32;
		let keys = validators
			.map(|(who, key)| {
				if key == pq::placeholder(&who.encode()) {
					placeholders += 1;
				}
				key
			})
			.collect();
		(keys, placeholders)
	}
}

impl<T: Config> sp_runtime::BoundToRuntimeAppPublic for Pallet<T> {
	type Public = AuthorityId;
}

impl<T: Config> OneSessionHandler<T::AccountId> for Pallet<T> {
	type Key = AuthorityId;

	fn on_genesis_session<'a, I: 'a>(validators: I)
	where
		I: Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let (keys, placeholders) = Self::keys_and_placeholders(validators);
		SessionKeys::<T>::put(&keys);
		// At genesis the current and queued sets are the same list.
		PlaceholderKeys::<T>::put(placeholders.saturating_mul(2));
		CurrentSet::<T>::mutate(|set| match set {
			Some(set) => set.authorities = keys,
			None => *set = Some(PqSetChange { set_id: 0, authorities: keys, phase: PqPhase::Off }),
		});
	}

	fn on_new_session<'a, I: 'a>(_changed: bool, validators: I, queued_validators: I)
	where
		I: Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let (keys, current) = Self::keys_and_placeholders(validators);
		let (_, queued) = Self::keys_and_placeholders(queued_validators);
		SessionKeys::<T>::put(keys);
		PlaceholderKeys::<T>::put(current.saturating_add(queued));
	}

	fn on_disabled(_validator_index: u32) {}
}
