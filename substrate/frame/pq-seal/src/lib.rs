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
//! PQ block seal authority keys and seal phase.
//!
//! Holds the [`AuthorityId`] of every session validator in the order `pallet_babe` receives them,
//! so a BABE authority index also indexes these keys. [`Authorities`] is the set of the current
//! BABE epoch, [`NextAuthorities`] the set of the next one. [`Phase`] decides which seals a block
//! needs.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;
pub use sp_consensus_pq_seal as seal;
pub mod equivocation;

use codec::Encode;
use frame_support::{traits::OneSessionHandler, WeakBoundedVec};
use seal::{AuthorityId, PqPhase};
use sp_std::vec::Vec;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
#[cfg(test)]
mod tests;

#[frame_support::pallet]
pub mod pallet {
	use super::*;
	use frame_support::pallet_prelude::*;
	use frame_system::pallet_prelude::*;

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config {
		/// Maximum number of authorities.
		#[pallet::constant]
		type MaxAuthorities: Get<u32>;

		/// Origin allowed to change [`Phase`].
		type AdminOrigin: EnsureOrigin<Self::RuntimeOrigin>;

		/// Placeholder keys among other PQ session keys that follow [`Phase`].
		type OtherPlaceholderKeys: Get<u32>;
	}

	/// Seal keys of the current BABE epoch's authorities.
	#[pallet::storage]
	pub type Authorities<T: Config> =
		StorageValue<_, WeakBoundedVec<AuthorityId, T::MaxAuthorities>, ValueQuery>;

	/// Seal keys of the next BABE epoch's authorities.
	#[pallet::storage]
	pub type NextAuthorities<T: Config> =
		StorageValue<_, WeakBoundedVec<AuthorityId, T::MaxAuthorities>, ValueQuery>;

	/// The seal phase.
	#[pallet::storage]
	pub type Phase<T: Config> = StorageValue<_, PqPhase, ValueQuery>;

	/// Number of [`placeholder`](Pallet::placeholder) keys in [`Authorities`] and
	/// [`NextAuthorities`] together.
	#[pallet::storage]
	pub type PlaceholderKeys<T: Config> = StorageValue<_, u32, ValueQuery>;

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
			Phase::<T>::put(self.phase);
		}
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// [`Phase`] changed.
		PhaseSet { phase: PqPhase },
	}

	#[pallet::error]
	pub enum Error<T> {
		/// A current or queued authority still has a placeholder seal key, or a placeholder in
		/// [`Config::OtherPlaceholderKeys`].
		PlaceholderKeys,
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Sets [`Phase`]. [`PqPhase::Required`] needs every current and queued seal key, and
		/// every key counted by [`Config::OtherPlaceholderKeys`], to be a real one.
		#[pallet::call_index(0)]
		#[pallet::weight(T::DbWeight::get().reads_writes(1, 1))]
		pub fn set_phase(origin: OriginFor<T>, phase: PqPhase) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			ensure!(
				phase < PqPhase::Required ||
					PlaceholderKeys::<T>::get().saturating_add(T::OtherPlaceholderKeys::get()) == 0,
				Error::<T>::PlaceholderKeys
			);
			Phase::<T>::put(phase);
			Self::deposit_event(Event::PhaseSet { phase });
			Ok(())
		}
	}
}

impl<T: Config> Pallet<T> {
	/// Seal key of authority `index` in the current set, or in the next set if `next`.
	pub fn seal_key(index: u32, next: bool) -> Option<AuthorityId> {
		// TODO(PQC): this reads and decodes every seal key in the set to return one, on every
		// proposed and imported block. A per-index storage map would read one key, at the cost
		// of a migration.
		let set = if next { NextAuthorities::<T>::get() } else { Authorities::<T>::get() };
		set.get(index as usize).cloned()
	}

	/// The seal key an upgrade gives validator `who` before it sets its own. It is
	/// `placeholder_public` over the key type and the encoded `who`.
	pub fn placeholder(who: &T::AccountId) -> AuthorityId {
		sp_application_crypto::placeholder_public(&seal::KEY_TYPE.0, &who.encode())
	}

	fn bound(keys: Vec<AuthorityId>) -> WeakBoundedVec<AuthorityId, T::MaxAuthorities> {
		WeakBoundedVec::force_from(keys, Some("PQ seal authorities exceed MaxAuthorities"))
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
				if key == Self::placeholder(who) {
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
		let keys = Self::bound(keys);
		Authorities::<T>::put(&keys);
		NextAuthorities::<T>::put(keys);
		PlaceholderKeys::<T>::put(placeholders.saturating_mul(2));
	}

	fn on_new_session<'a, I: 'a>(_changed: bool, validators: I, queued_validators: I)
	where
		I: Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		let (current, current_placeholders) = Self::keys_and_placeholders(validators);
		let (queued, queued_placeholders) = Self::keys_and_placeholders(queued_validators);
		Authorities::<T>::put(Self::bound(current));
		NextAuthorities::<T>::put(Self::bound(queued));
		PlaceholderKeys::<T>::put(current_placeholders.saturating_add(queued_placeholders));
	}

	fn on_disabled(_validator_index: u32) {}
}
