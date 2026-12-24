// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Switch from ed25519 to hybrid GRANDPA keys at a session boundary.

use crate::{migrations::SwitchToHybrid, mock::*, *};
use codec::Encode;
use frame_support::{
	storage::unhashed,
	traits::{Get, OnFinalize, OnRuntimeUpgrade},
};
use sp_consensus_grandpa::{ConsensusLog, ScheduledChange};
use sp_core::ConstU32;

/// Runs `SwitchToHybrid` with delay `D` over ed25519-encoded GRANDPA state.
fn switch_with_classical_state<D: Get<u32>>() {
	unhashed::put(&Authorities::<Test>::hashed_key(), &vec![([7u8; 32], 1u64)]);
	unhashed::put(&PendingChange::<Test>::hashed_key(), &(1u64, 0u64, vec![([7u8; 32], 1u64)]));
	NextForced::<Test>::put(1_000);
	Stalled::<Test>::put((5, 5));
	SwitchToHybrid::<Test, D>::on_runtime_upgrade();
}

fn sorted(mut list: AuthorityList) -> AuthorityList {
	list.sort_by(|a, b| a.0.cmp(&b.0));
	list
}

#[test]
fn switch_to_hybrid_clears_classical_state() {
	new_test_ext(vec![(1, 1), (2, 1), (3, 1)]).execute_with(|| {
		start_session(1);
		switch_with_classical_state::<ConstU32<3>>();

		assert!(unhashed::get_raw(&Authorities::<Test>::hashed_key()).is_none());
		assert!(unhashed::get_raw(&PendingChange::<Test>::hashed_key()).is_none());
		assert_eq!(NextForced::<Test>::get(), None);
		assert_eq!(Stalled::<Test>::get(), None);
		assert_eq!(PqSwitchSession::<Test>::get(), Some(4));

		PqSwitchSession::<Test>::put(9);
		SwitchToHybrid::<Test, ConstU32<3>>::on_runtime_upgrade();
		assert_eq!(PqSwitchSession::<Test>::get(), Some(9));
	});
}

#[test]
fn switch_to_hybrid_keeps_hybrid_state() {
	new_test_ext(vec![(1, 1), (2, 1), (3, 1)]).execute_with(|| {
		start_session(1);
		let authorities = Grandpa::grandpa_authorities();
		SwitchToHybrid::<Test, ConstU32<3>>::on_runtime_upgrade();
		assert_eq!(Grandpa::grandpa_authorities(), authorities);
		assert_eq!(PqSwitchSession::<Test>::get(), None);
	});
}

#[test]
fn switch_to_hybrid_delay_is_at_least_two_sessions() {
	new_test_ext(vec![(1, 1), (2, 1), (3, 1)]).execute_with(|| {
		start_session(1);
		switch_with_classical_state::<ConstU32<0>>();
		assert_eq!(PqSwitchSession::<Test>::get(), Some(3));
	});
}

#[test]
fn forced_change_at_switch_session() {
	let validators = vec![(1, 1), (2, 1), (3, 1)];
	new_test_ext(validators.clone()).execute_with(|| {
		start_session(1);
		switch_with_classical_state::<ConstU32<3>>();
		let set_id = CurrentSetId::<Test>::get();

		for session in 2..4 {
			start_session(session);
			Grandpa::on_finalize(System::block_number());
			assert!(System::digest().logs.is_empty(), "no GRANDPA log before the switch");
			assert!(PendingChange::<Test>::get().is_none());
			assert_eq!(CurrentSetId::<Test>::get(), set_id);
			assert_eq!(SetIdSession::<Test>::get(set_id), Some(session));
		}

		start_session(4);
		let number = System::block_number();
		Grandpa::on_finalize(number);

		let authorities = Grandpa::grandpa_authorities();
		assert_eq!(sorted(authorities.clone()), sorted(to_authorities(validators)));
		let log = grandpa_log(ConsensusLog::ForcedChange(
			number - 1,
			ScheduledChange { next_authorities: authorities, delay: 0 },
		));
		assert_eq!(System::digest().logs, vec![log]);
		assert_eq!(CurrentSetId::<Test>::get(), set_id + 1);
		assert_eq!(SetIdSession::<Test>::get(set_id + 1), Some(4));
		assert_eq!(PqSwitchSession::<Test>::get(), None);
		assert_eq!(Stalled::<Test>::get(), None);
		assert!(PendingChange::<Test>::get().is_none());
	});
}

#[test]
fn switch_waits_for_real_queued_keys() {
	new_test_ext(vec![(1, 1), (2, 1), (3, 1)]).execute_with(|| {
		start_session(1);
		switch_with_classical_state::<ConstU32<3>>();
		let real = pallet_session::NextKeys::<Test>::get(0u64).unwrap();
		let placeholder = TestSessionKeys {
			grandpa_authority: sp_consensus_grandpa::hybrid::placeholder(&0u64.encode()),
		};
		pallet_session::NextKeys::<Test>::insert(0u64, placeholder);

		start_session(2);
		assert_eq!(PqSwitchSession::<Test>::get(), Some(4));
		start_session(3);
		assert_eq!(PqSwitchSession::<Test>::get(), Some(5));
		System::assert_has_event(Event::PqSwitchPostponed { session: 5 }.into());
		start_session(4);
		assert_eq!(PqSwitchSession::<Test>::get(), Some(6));

		pallet_session::NextKeys::<Test>::insert(0u64, real);
		let set_id = CurrentSetId::<Test>::get();
		start_session(5);
		assert_eq!(PqSwitchSession::<Test>::get(), Some(6));
		start_session(6);
		Grandpa::on_finalize(System::block_number());
		assert_eq!(PqSwitchSession::<Test>::get(), None);
		assert_eq!(CurrentSetId::<Test>::get(), set_id + 1);
		assert!(!Grandpa::grandpa_authorities()
			.iter()
			.any(|(key, _)| *key == sp_consensus_grandpa::hybrid::placeholder(&0u64.encode())));
	});
}
