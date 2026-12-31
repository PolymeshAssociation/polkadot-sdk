// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

use crate::{self as pallet_grandpa_pq, *};
use codec::Decode;
use frame_support::{
	assert_noop, assert_ok, derive_impl, parameter_types,
	traits::{ConstU128, ConstU32, ConstU64, Hooks},
};
use frame_system::EnsureRoot;
use sp_consensus_grandpa::{AuthorityId as GrandpaId, ConsensusLog, GRANDPA_ENGINE_ID};
use sp_core::{crypto::Pair, ed25519};
use sp_runtime::{impl_opaque_keys, BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
	pub enum Test {
		System: frame_system,
		Balances: pallet_balances,
		Session: pallet_session,
		Grandpa: pallet_grandpa,
		GrandpaPq: pallet_grandpa_pq,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
	type AccountData = pallet_balances::AccountData<u128>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
	type Balance = u128;
	type ExistentialDeposit = ConstU128<1>;
	type AccountStore = System;
}

impl_opaque_keys! {
	pub struct TestSessionKeys {
		pub grandpa: Grandpa,
		pub grandpa_pq: GrandpaPq,
	}
}

parameter_types! {
	/// The validators the next rotation queues; `None` keeps the current ones.
	pub static NextValidators: Option<Vec<u64>> = None;
}

pub struct TestSessionManager;
impl pallet_session::SessionManager<u64> for TestSessionManager {
	fn new_session(_: u32) -> Option<Vec<u64>> {
		NextValidators::mutate(|validators| validators.take())
	}
	fn end_session(_: u32) {}
	fn start_session(_: u32) {}
}

impl pallet_session::Config for Test {
	type RuntimeEvent = RuntimeEvent;
	type ValidatorId = u64;
	type ValidatorIdOf = sp_runtime::traits::ConvertInto;
	type ShouldEndSession = pallet_session::PeriodicSessions<ConstU64<1000>, ConstU64<0>>;
	type NextSessionRotation = pallet_session::PeriodicSessions<ConstU64<1000>, ConstU64<0>>;
	type SessionManager = TestSessionManager;
	type SessionHandler = <TestSessionKeys as sp_runtime::traits::OpaqueKeys>::KeyTypeIdProviders;
	type Keys = TestSessionKeys;
	type DisablingStrategy = ();
	type WeightInfo = ();
	type Currency = Balances;
	type KeyDeposit = ();
}

parameter_types! {
	pub const MaxSetIdSessionEntries: u64 = 3;
}

impl pallet_grandpa::Config for Test {
	type RuntimeEvent = RuntimeEvent;
	type WeightInfo = ();
	type MaxAuthorities = ConstU32<100>;
	type MaxNominators = ConstU32<100>;
	type MaxSetIdSessionEntries = MaxSetIdSessionEntries;
	type KeyOwnerProof = sp_session::MembershipProof;
	type EquivocationReportSystem = ();
}

impl Config for Test {
	type AdminOrigin = EnsureRoot<u64>;
	type EquivocationReportSystem = ();
	type WeightInfo = ();
}

fn grandpa_key(v: u64) -> GrandpaId {
	ed25519::Pair::from_string(&format!("//{v}"), None).unwrap().public().into()
}

fn pq_key(v: u64) -> AuthorityId {
	pq::AuthorityPair::from_string(&format!("//{v}"), None).unwrap().public()
}

fn session_keys(v: u64, pq: AuthorityId) -> TestSessionKeys {
	TestSessionKeys { grandpa: grandpa_key(v), grandpa_pq: pq }
}

fn new_test_ext_with(pq_keys: &[(u64, AuthorityId)], phase: PqPhase) -> sp_io::TestExternalities {
	let mut storage = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
	pallet_balances::GenesisConfig::<Test> {
		balances: pq_keys.iter().map(|(v, _)| (*v, 1_000)).collect(),
		..Default::default()
	}
	.assimilate_storage(&mut storage)
	.unwrap();
	pallet_session::GenesisConfig::<Test> {
		keys: pq_keys.iter().map(|(v, k)| (*v, *v, session_keys(*v, k.clone()))).collect(),
		..Default::default()
	}
	.assimilate_storage(&mut storage)
	.unwrap();
	pallet_grandpa_pq::GenesisConfig::<Test> { phase, ..Default::default() }
		.assimilate_storage(&mut storage)
		.unwrap();
	let mut ext = sp_io::TestExternalities::new(storage);
	ext.execute_with(|| System::set_block_number(1));
	ext
}

fn new_test_ext() -> sp_io::TestExternalities {
	new_test_ext_with(&[(1, pq_key(1)), (2, pq_key(2)), (3, pq_key(3))], PqPhase::Off)
}

/// `new_test_ext` with an in-memory keystore.
#[cfg(feature = "runtime-benchmarks")]
pub(crate) fn new_bench_ext() -> sp_io::TestExternalities {
	let mut ext = new_test_ext();
	ext.register_extension(sp_keystore::KeystoreExt::new(
		sp_keystore::testing::MemoryKeystore::new(),
	));
	ext
}

/// Finalizes the current block and starts the next one with an empty digest.
fn next_block() {
	let n = System::block_number();
	Grandpa::on_finalize(n);
	GrandpaPq::on_finalize(n);
	System::initialize(&(n + 1), &Default::default(), &Default::default());
}

/// Rotates the session in the current block.
fn rotate() {
	Session::rotate_session();
}

/// The GRANDPA and post-quantum change digests deposited in the current block.
fn changes() -> (Option<ConsensusLog<u64>>, Option<PqSetChange>) {
	let logs = System::digest().logs;
	let grandpa = logs.iter().find_map(|log| log.consensus_try_to(&GRANDPA_ENGINE_ID));
	let pq = logs.iter().find_map(|log| match log {
		DigestItem::Consensus(id, raw) if *id == pq::ENGINE_ID => {
			Some(PqSetChange::decode(&mut &raw[..]).unwrap())
		},
		_ => None,
	});
	(grandpa, pq)
}

/// Finalizes the current block and returns its change digests.
fn finalize() -> (Option<ConsensusLog<u64>>, Option<PqSetChange>) {
	let n = System::block_number();
	Grandpa::on_finalize(n);
	GrandpaPq::on_finalize(n);
	let digests = changes();
	System::initialize(&(n + 1), &Default::default(), &Default::default());
	digests
}

#[test]
fn genesis_set_has_the_session_keys_and_genesis_phase() {
	new_test_ext_with(&[(1, pq_key(1)), (2, pq_key(2))], PqPhase::Shadow).execute_with(|| {
		assert_eq!(
			GrandpaPq::pq_set(),
			PqSetChange {
				set_id: 0,
				authorities: vec![pq_key(1), pq_key(2)],
				phase: PqPhase::Shadow
			}
		);
		assert_eq!(SetIdPhase::<Test>::get(0), Some(PqPhase::Shadow));
	});
}

#[test]
fn every_grandpa_change_carries_a_pq_set_change() {
	new_test_ext().execute_with(|| {
		for (validators, set_id) in [(vec![1, 2], 1u64), (vec![1, 2, 3], 2), (vec![3], 3)] {
			NextValidators::set(Some(validators));
			// The queued set becomes current at the rotation after the one that queues it.
			rotate();
			next_block();
			rotate();
			let (grandpa, pq) = finalize();
			let Some(ConsensusLog::ScheduledChange(change)) = grandpa else {
				panic!("no GRANDPA change for set {set_id}");
			};
			let pq = pq.expect("PQ set change beside the GRANDPA one");
			assert_eq!(pq.set_id, set_id);
			assert_eq!(pq.authorities.len(), change.next_authorities.len());
			let session = Session::validators();
			assert_eq!(pq.authorities, session.iter().map(|v| pq_key(*v)).collect::<Vec<_>>());
			assert_eq!(pq.phase, PqPhase::Off);
			assert_eq!(GrandpaPq::pq_set(), pq);
		}
	});
}

#[test]
fn added_by_upgrade_signals_from_the_next_grandpa_change() {
	new_test_ext().execute_with(|| {
		// A chain at GRANDPA set 3 that has not run this pallet.
		pallet_grandpa::CurrentSetId::<Test>::put(3);
		CurrentSet::<Test>::kill();
		SetIdPhase::<Test>::remove(0);
		GrandpaPq::on_runtime_upgrade();
		assert_eq!(LastSignaledSet::<Test>::get(), 3);
		assert_eq!(finalize(), (None, None));

		NextValidators::set(Some(vec![1, 2]));
		rotate();
		next_block();
		rotate();
		let (grandpa, pq) = finalize();
		assert!(matches!(grandpa, Some(ConsensusLog::ScheduledChange(_))));
		let pq = pq.expect("PQ set change beside the GRANDPA one");
		assert_eq!(
			(pq.set_id, pq.authorities, pq.phase),
			(4, vec![pq_key(1), pq_key(2)], PqPhase::Off)
		);

		// A later upgrade leaves the signaled set alone.
		GrandpaPq::on_runtime_upgrade();
		assert_eq!(LastSignaledSet::<Test>::get(), 4);
	});
}

#[test]
fn a_block_without_a_grandpa_change_has_no_pq_set_change() {
	new_test_ext().execute_with(|| {
		rotate();
		assert_eq!(finalize(), (None, None));
		assert_eq!(finalize(), (None, None));
	});
}

#[test]
fn set_phase_schedules_a_standard_change_with_the_current_authorities() {
	new_test_ext().execute_with(|| {
		let authorities = Grandpa::grandpa_authorities();
		assert_noop!(
			GrandpaPq::set_phase(RuntimeOrigin::signed(1), PqPhase::Shadow),
			DispatchError::BadOrigin
		);
		assert_ok!(GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Shadow));
		assert_eq!(pallet_grandpa::CurrentSetId::<Test>::get(), 1);
		assert_eq!(pallet_grandpa::SetIdSession::<Test>::get(1), Some(Session::current_index()));
		let (grandpa, pq) = finalize();
		let Some(ConsensusLog::ScheduledChange(change)) = grandpa else { panic!("no change") };
		assert_eq!(change.next_authorities, authorities);
		assert_eq!(change.delay, 0);
		let pq = pq.unwrap();
		assert_eq!((pq.set_id, pq.phase), (1, PqPhase::Shadow));
		assert_eq!(GrandpaPq::pq_set(), pq);

		// The phase carries over to later sets.
		NextValidators::set(Some(vec![1, 2]));
		rotate();
		next_block();
		rotate();
		let (_, pq) = finalize();
		assert_eq!(pq.map(|pq| (pq.set_id, pq.phase)), Some((2, PqPhase::Shadow)));
	});
}

#[test]
fn set_phase_fails_while_a_change_is_pending() {
	new_test_ext().execute_with(|| {
		assert_ok!(GrandpaPq::force_phase(RuntimeOrigin::root(), PqPhase::Shadow, 5, 0));
		assert_noop!(
			GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Required),
			pallet_grandpa::Error::<Test>::ChangePending
		);
	});
}

#[test]
fn force_phase_is_enacted_after_its_delay() {
	new_test_ext().execute_with(|| {
		assert_ok!(GrandpaPq::force_phase(RuntimeOrigin::root(), PqPhase::Shadow, 2, 0));
		let (grandpa, pq) = finalize();
		assert!(matches!(grandpa, Some(ConsensusLog::ForcedChange(0, _))));
		let pq = pq.unwrap();
		assert_eq!((pq.set_id, pq.phase), (1, PqPhase::Shadow));
		// Signaled in block 1, enacted in block 3.
		assert_eq!(GrandpaPq::pq_set().phase, PqPhase::Off);
		next_block();
		assert_eq!(GrandpaPq::pq_set().phase, PqPhase::Off);
		next_block();
		assert_eq!(GrandpaPq::pq_set(), pq);
	});
}

#[test]
fn required_needs_real_current_and_queued_keys() {
	let placeholder = pq::placeholder(&2u64.encode());
	new_test_ext_with(&[(1, pq_key(1)), (2, placeholder.clone())], PqPhase::Off).execute_with(
		|| {
			assert_eq!(PlaceholderKeys::<Test>::get(), 2);
			assert_noop!(
				GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Required),
				Error::<Test>::PlaceholderKeys
			);

			// Validator 2 set a real key: queued first, current one rotation later.
			let (a, b) = (1u64, 2u64);
			let current = [(&a, pq_key(1)), (&b, placeholder.clone())];
			let real = [(&a, pq_key(1)), (&b, pq_key(2))];
			<GrandpaPq as OneSessionHandler<u64>>::on_new_session(
				true,
				current.iter().cloned(),
				real.iter().cloned(),
			);
			assert_eq!(PlaceholderKeys::<Test>::get(), 1);
			assert_noop!(
				GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Required),
				Error::<Test>::PlaceholderKeys
			);
			<GrandpaPq as OneSessionHandler<u64>>::on_new_session(
				true,
				real.iter().cloned(),
				real.iter().cloned(),
			);
			assert_eq!(PlaceholderKeys::<Test>::get(), 0);
			assert_ok!(GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Required));
		},
	);
}

#[test]
fn set_id_phase_is_pruned_like_set_id_session() {
	new_test_ext().execute_with(|| {
		for _ in 0..4 {
			assert_ok!(GrandpaPq::set_phase(RuntimeOrigin::root(), PqPhase::Shadow));
			finalize();
		}
		assert_eq!(pallet_grandpa::CurrentSetId::<Test>::get(), 4);
		let kept: Vec<_> = (0..=4).filter(|id| SetIdPhase::<Test>::get(id).is_some()).collect();
		let sessions: Vec<_> = (0..=4)
			.filter(|id| pallet_grandpa::SetIdSession::<Test>::get(id).is_some())
			.collect();
		assert_eq!(kept, vec![2, 3, 4]);
		assert_eq!(kept, sessions);
	});
}

#[test]
fn placeholder_differs_per_validator_and_from_dev_keys() {
	assert_ne!(pq::placeholder(&1u64.encode()), pq::placeholder(&2u64.encode()));
	assert_ne!(pq::placeholder(&1u64.encode()), pq_key(1));
}
