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

//! PQ block seal authority keys.
//!
//! Holds the [`AuthorityId`] of every session validator in the order `pallet_babe` receives them,
//! so a BABE authority index also indexes these keys. [`Authorities`] is the set of the current
//! BABE epoch, [`NextAuthorities`] the set of the next one. [`SealRequired`] makes the node reject
//! blocks without a valid seal.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;
pub use sp_consensus_pq_seal as seal;
pub mod equivocation;

use frame_support::{traits::OneSessionHandler, WeakBoundedVec};
use seal::AuthorityId;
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

		/// Origin allowed to change [`SealRequired`].
		type AdminOrigin: EnsureOrigin<Self::RuntimeOrigin>;
	}

	/// Seal keys of the current BABE epoch's authorities.
	#[pallet::storage]
	pub type Authorities<T: Config> =
		StorageValue<_, WeakBoundedVec<AuthorityId, T::MaxAuthorities>, ValueQuery>;

	/// Seal keys of the next BABE epoch's authorities.
	#[pallet::storage]
	pub type NextAuthorities<T: Config> =
		StorageValue<_, WeakBoundedVec<AuthorityId, T::MaxAuthorities>, ValueQuery>;

	/// Whether blocks without a valid seal are rejected.
	#[pallet::storage]
	pub type SealRequired<T: Config> = StorageValue<_, bool, ValueQuery>;

	#[pallet::genesis_config]
	#[derive(frame_support::DefaultNoBound)]
	pub struct GenesisConfig<T: Config> {
		pub seal_required: bool,
		#[serde(skip)]
		pub _config: core::marker::PhantomData<T>,
	}

	#[pallet::genesis_build]
	impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
		fn build(&self) {
			SealRequired::<T>::put(self.seal_required);
		}
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// [`SealRequired`] changed.
		SealRequiredSet { required: bool },
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Sets [`SealRequired`].
		#[pallet::call_index(0)]
		#[pallet::weight(T::DbWeight::get().writes(1))]
		pub fn set_seal_required(origin: OriginFor<T>, required: bool) -> DispatchResult {
			T::AdminOrigin::ensure_origin(origin)?;
			SealRequired::<T>::put(required);
			Self::deposit_event(Event::SealRequiredSet { required });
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

	fn bound(keys: Vec<AuthorityId>) -> WeakBoundedVec<AuthorityId, T::MaxAuthorities> {
		WeakBoundedVec::force_from(keys, Some("PQ seal authorities exceed MaxAuthorities"))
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
		let keys = Self::bound(validators.map(|(_, k)| k).collect());
		Authorities::<T>::put(&keys);
		NextAuthorities::<T>::put(keys);
	}

	fn on_new_session<'a, I: 'a>(_changed: bool, validators: I, queued_validators: I)
	where
		I: Iterator<Item = (&'a T::AccountId, AuthorityId)>,
	{
		Authorities::<T>::put(Self::bound(validators.map(|(_, k)| k).collect()));
		NextAuthorities::<T>::put(Self::bound(queued_validators.map(|(_, k)| k).collect()));
	}

	fn on_disabled(_validator_index: u32) {}
}
