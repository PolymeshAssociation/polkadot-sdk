// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

use crate::{self as pallet_pq_seal, *};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types};
use frame_system::EnsureRoot;
use seal::AuthorityPair;
use sp_core::{crypto::ByteArray, Pair};
use sp_runtime::{traits::Header as _, BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;
type Header = <Block as sp_runtime::traits::Block>::Header;

frame_support::construct_runtime!(
	pub enum Test {
		System: frame_system,
		PqSeal: pallet_pq_seal,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
}

parameter_types! {
	pub const MaxAuthorities: u32 = 8;
	pub static OtherPlaceholders: u32 = 0;
}

impl Config for Test {
	type MaxAuthorities = MaxAuthorities;
	type AdminOrigin = EnsureRoot<u64>;
	type OtherPlaceholderKeys = OtherPlaceholders;
}

fn key(seed: &str) -> AuthorityId {
	AuthorityPair::from_string(&format!("//{seed}"), None).unwrap().public()
}

fn new_test_ext() -> sp_io::TestExternalities {
	let storage = RuntimeGenesisConfig::default().build_storage().unwrap();
	let mut ext = sp_io::TestExternalities::new(storage);
	ext.execute_with(|| System::set_block_number(1));
	ext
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

fn session(keys: &[(u64, AuthorityId)]) -> impl Iterator<Item = (&u64, AuthorityId)> {
	keys.iter().map(|(a, k)| (a, k.clone()))
}

#[test]
fn genesis_session_sets_both_sets() {
	new_test_ext().execute_with(|| {
		let keys = vec![(1, key("Alice")), (2, key("Bob"))];
		PqSeal::on_genesis_session(session(&keys));
		assert_eq!(PqSeal::seal_key(1, false), Some(keys[1].1.clone()));
		assert_eq!(PqSeal::seal_key(1, true), Some(keys[1].1.clone()));
		assert_eq!(PqSeal::seal_key(2, false), None);
	});
}

#[test]
fn new_session_keeps_order() {
	new_test_ext().execute_with(|| {
		let current = vec![(1, key("Alice")), (2, key("Bob"))];
		let queued = vec![(3, key("Charlie")), (1, key("Alice")), (2, key("Bob"))];
		PqSeal::on_new_session(true, session(&current), session(&queued));
		assert_eq!(PqSeal::seal_keys(false), vec![key("Alice"), key("Bob")]);
		assert_eq!(PqSeal::seal_keys(true), vec![key("Charlie"), key("Alice"), key("Bob")]);
		assert_eq!(PqSeal::seal_key(0, true), Some(key("Charlie")));
	});
}

#[test]
fn smaller_new_set_removes_trailing_keys() {
	new_test_ext().execute_with(|| {
		let three = vec![(1, key("Alice")), (2, key("Bob")), (3, key("Charlie"))];
		PqSeal::on_genesis_session(session(&three));
		let one = vec![(2, key("Bob"))];
		PqSeal::on_new_session(true, session(&one), session(&one));
		for next in [false, true] {
			assert_eq!(PqSeal::seal_keys(next), vec![key("Bob")]);
			assert_eq!(PqSeal::seal_key(1, next), None);
			assert_eq!(PqSeal::seal_key(2, next), None);
		}
		assert_eq!(Authorities::<Test>::iter().count(), 1);
		assert_eq!(NextAuthorities::<Test>::iter().count(), 1);
	});
}

#[test]
fn set_phase_needs_admin() {
	new_test_ext().execute_with(|| {
		assert_eq!(Phase::<Test>::get(), PqPhase::Off);
		assert_noop!(
			PqSeal::set_phase(RuntimeOrigin::signed(1), PqPhase::Shadow),
			DispatchError::BadOrigin
		);
		for phase in [PqPhase::Shadow, PqPhase::Required, PqPhase::Off] {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), phase));
			assert_eq!(Phase::<Test>::get(), phase);
			System::assert_last_event(Event::PhaseSet { phase }.into());
		}
	});
}

#[test]
fn required_needs_real_current_and_queued_keys() {
	new_test_ext().execute_with(|| {
		let current = vec![(1, key("Alice")), (2, PqSeal::placeholder(&2))];
		PqSeal::on_genesis_session(session(&current));
		assert_eq!(PlaceholderKeys::<Test>::get(), 2);
		assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Shadow));
		assert_noop!(
			PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required),
			Error::<Test>::PlaceholderKeys
		);

		// Validator 2 rotated: queued, not yet current.
		let queued = vec![(1, key("Alice")), (2, key("Bob"))];
		PqSeal::on_new_session(true, session(&current), session(&queued));
		assert_eq!(PlaceholderKeys::<Test>::get(), 1);
		assert_noop!(
			PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required),
			Error::<Test>::PlaceholderKeys
		);

		PqSeal::on_new_session(true, session(&queued), session(&queued));
		assert_eq!(PlaceholderKeys::<Test>::get(), 0);
		assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
	});
}

#[test]
fn required_needs_real_keys_in_the_other_pallets_too() {
	new_test_ext().execute_with(|| {
		OtherPlaceholders::set(1);
		assert_noop!(
			PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required),
			Error::<Test>::PlaceholderKeys
		);
		assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Shadow));
		OtherPlaceholders::set(0);
		assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
	});
}

#[test]
fn placeholder_is_per_validator_and_not_a_keystore_key() {
	assert_ne!(PqSeal::placeholder(&1), PqSeal::placeholder(&2));
	assert_ne!(PqSeal::placeholder(&1), key("Alice"));
}

// B12: offence-report guards and PQ seal checks.

use crate::equivocation::{check_pq_sealed, RejectInPqMode};
use sp_runtime::transaction_validity::TransactionValidityError;
use sp_staking::offence::OffenceReportSystem;

thread_local! {
	static CALLS: core::cell::RefCell<u32> = const { core::cell::RefCell::new(0) };
}

struct CountingInner;
impl OffenceReportSystem<u64, u64> for CountingInner {
	type Longevity = frame_support::traits::ConstU64<1>;

	fn publish_evidence(_evidence: u64) -> Result<(), ()> {
		CALLS.with(|c| *c.borrow_mut() += 1);
		Ok(())
	}

	fn check_evidence(_evidence: u64) -> Result<(), TransactionValidityError> {
		CALLS.with(|c| *c.borrow_mut() += 1);
		Ok(())
	}

	fn process_evidence(_reporter: u64, _evidence: u64) -> Result<(), sp_runtime::DispatchError> {
		CALLS.with(|c| *c.borrow_mut() += 1);
		Ok(())
	}
}

type Guarded = RejectInPqMode<Test, CountingInner>;

#[test]
fn reject_in_pq_mode_delegates_below_required() {
	CALLS.with(|c| *c.borrow_mut() = 0);
	new_test_ext().execute_with(|| {
		for phase in [PqPhase::Off, PqPhase::Shadow] {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), phase));
			assert!(Guarded::publish_evidence(1).is_ok());
			assert!(Guarded::check_evidence(1).is_ok());
			assert!(Guarded::process_evidence(1, 1).is_ok());
		}
	});
	assert_eq!(CALLS.with(|c| *c.borrow()), 6);
}

#[test]
fn reject_in_pq_mode_blocks_all_methods_when_required() {
	CALLS.with(|c| *c.borrow_mut() = 0);
	new_test_ext().execute_with(|| {
		assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
		assert!(Guarded::publish_evidence(1).is_err());
		assert!(matches!(
			Guarded::check_evidence(1),
			Err(TransactionValidityError::Invalid(
				sp_runtime::transaction_validity::InvalidTransaction::Call
			))
		));
		assert!(Guarded::process_evidence(1, 1).is_err());
	});
	assert_eq!(CALLS.with(|c| *c.borrow()), 0);
}

#[test]
fn check_pq_sealed_accepts_valid_babe_then_pq_seal() {
	use sp_runtime::Digest;
	let pair = AuthorityPair::from_string("//Alice", None).unwrap();
	let mut header: Header =
		Header::new(1, Default::default(), Default::default(), [7; 32].into(), Digest::default());
	let payload = sp_consensus_pq_seal::signing_payload(header.hash().as_ref());
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(seal::ENGINE_ID, pair.sign(&payload).to_raw_vec()));
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64]));
	assert!(check_pq_sealed(&header, &pair.public()).is_some());
}

#[test]
fn check_pq_sealed_rejects_missing_or_misordered_seals() {
	use sp_runtime::Digest;
	let pair = AuthorityPair::from_string("//Alice", None).unwrap();
	let mut header: Header =
		Header::new(1, Default::default(), Default::default(), [7; 32].into(), Digest::default());
	// No seals.
	assert!(check_pq_sealed(&header, &pair.public()).is_none());
	// PQ seal after the BABE seal.
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64]));
	let payload = sp_consensus_pq_seal::signing_payload(header.hash().as_ref());
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(seal::ENGINE_ID, pair.sign(&payload).to_raw_vec()));
	assert!(check_pq_sealed(&header, &pair.public()).is_none());
}

#[test]
fn check_pq_sealed_rejects_wrong_key() {
	use sp_runtime::Digest;
	let pair = AuthorityPair::from_string("//Alice", None).unwrap();
	let other = AuthorityPair::from_string("//Bob", None).unwrap();
	let mut header: Header =
		Header::new(1, Default::default(), Default::default(), [7; 32].into(), Digest::default());
	let payload = sp_consensus_pq_seal::signing_payload(header.hash().as_ref());
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(seal::ENGINE_ID, pair.sign(&payload).to_raw_vec()));
	header
		.digest_mut()
		.logs
		.push(sp_runtime::DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64]));
	assert!(check_pq_sealed(&header, &other.public()).is_none());
}

// B12: the BABE report system checks PQ seals on both headers.

mod babe_report {
	use super::*;
	use crate::equivocation::{PqBabeEquivocationReportSystem, PqKeyOwnerProof};
	use sp_consensus_babe::EquivocationProof;
	use sp_consensus_pq_seal::signing_payload;
	use sp_runtime::{transaction_validity::TransactionValidityError, Digest, DigestItem};
	use sp_staking::offence::OffenceReportSystem;

	type Report =
		(EquivocationProof<<Block as sp_runtime::traits::Block>::Header>, PqKeyOwnerProof);

	struct Inner;
	impl OffenceReportSystem<Option<u64>, Report> for Inner {
		type Longevity = frame_support::traits::ConstU64<1>;
		fn publish_evidence(_: Report) -> Result<(), ()> {
			Ok(())
		}
		fn check_evidence(_: Report) -> Result<(), TransactionValidityError> {
			Ok(())
		}
		fn process_evidence(_: Option<u64>, _: Report) -> Result<(), sp_runtime::DispatchError> {
			Ok(())
		}
	}

	type Guarded = PqBabeEquivocationReportSystem<Test, Inner>;

	fn sealed_header(pair: &AuthorityPair, babe_seal_first: bool) -> Header {
		sealed_header_salted(pair, babe_seal_first, 0)
	}

	fn sealed_header_salted(pair: &AuthorityPair, babe_seal_first: bool, salt: u8) -> Header {
		let mut state_root = sp_core::H256::zero();
		state_root.0[0] = salt;
		let mut header: Header =
			Header::new(1, Default::default(), state_root, [7; 32].into(), Digest::default());
		let payload = signing_payload(header.hash().as_ref());
		let pq = DigestItem::Seal(seal::ENGINE_ID, pair.sign(&payload).to_raw_vec());
		let babe = DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64]);
		if babe_seal_first {
			header.digest_mut().logs.extend([babe, pq]);
		} else {
			header.digest_mut().logs.extend([pq, babe]);
		}
		header
	}

	fn report(first: Header, second: Header, pq_key: AuthorityId) -> Report {
		(
			EquivocationProof {
				offender: sp_consensus_babe::AuthorityId::try_from(&[1u8; 32][..]).unwrap(),
				slot: 10.into(),
				first_header: first,
				second_header: second,
			},
			PqKeyOwnerProof {
				babe: Default::default(),
				pq_key: Box::new(pq_key),
				pq: Default::default(),
			},
		)
	}

	#[test]
	fn valid_seals_on_distinct_headers_pass() {
		new_test_ext().execute_with(|| {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
			let pair = AuthorityPair::from_string("//Alice", None).unwrap();
			let first = sealed_header_salted(&pair, false, 1);
			let evidence = report(first, sealed_header_salted(&pair, false, 2), pair.public());
			assert!(Guarded::check_evidence(evidence).is_ok());
		});
	}

	#[test]
	fn reports_pass_through_below_required() {
		new_test_ext().execute_with(|| {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Shadow));
			let pair = AuthorityPair::from_string("//Alice", None).unwrap();
			// No seals at all: accepted below `Required`.
			let header: Header = Header::new(
				1,
				Default::default(),
				Default::default(),
				[7; 32].into(),
				Digest::default(),
			);
			let evidence = report(header.clone(), header, pair.public());
			assert!(Guarded::check_evidence(evidence).is_ok());
		});
	}

	#[test]
	fn replayed_header_with_a_different_babe_seal_is_rejected() {
		new_test_ext().execute_with(|| {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
			let pair = AuthorityPair::from_string("//Alice", None).unwrap();
			// Two headers with identical unsigned content but different BABE seals, as a quantum
			// attacker would produce by re-signing one genuine block.
			let first = sealed_header(&pair, false);
			let mut second = sealed_header(&pair, false);
			if let DigestItem::Seal(_, ref mut sig) = second.digest_mut().logs.last_mut().unwrap() {
				*sig = vec![9; 64];
			}
			assert_ne!(first.hash(), second.hash());
			let evidence = report(first, second, pair.public());
			assert!(Guarded::check_evidence(evidence).is_err());
		});
	}

	#[test]
	fn missing_or_forged_seal_is_rejected() {
		new_test_ext().execute_with(|| {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
			let pair = AuthorityPair::from_string("//Alice", None).unwrap();
			let other = AuthorityPair::from_string("//Bob", None).unwrap();
			let missing = report(
				Header::new(
					1,
					Default::default(),
					Default::default(),
					[7; 32].into(),
					Digest::default(),
				),
				sealed_header(&pair, false),
				pair.public(),
			);
			assert!(Guarded::check_evidence(missing).is_err());
			let forged =
				report(sealed_header(&other, false), sealed_header(&pair, false), pair.public());
			assert!(Guarded::check_evidence(forged).is_err());
			let misordered =
				report(sealed_header(&pair, true), sealed_header(&pair, false), pair.public());
			assert!(Guarded::check_evidence(misordered).is_err());
		});
	}

	#[test]
	fn pq_key_of_another_validator_is_rejected() {
		new_test_ext().execute_with(|| {
			assert_ok!(PqSeal::set_phase(RuntimeOrigin::root(), PqPhase::Required));
			let pair = AuthorityPair::from_string("//Alice", None).unwrap();
			let other = AuthorityPair::from_string("//Bob", None).unwrap();
			let evidence =
				report(sealed_header(&pair, false), sealed_header(&pair, false), other.public());
			assert!(Guarded::check_evidence(evidence).is_err());
		});
	}
}

// B12: `PqKeyOwnerProofSystem::check_proof` rejects proofs for another validator or session.

mod key_owner_proof {
	use super::*;
	use crate::equivocation::{PqKeyOwnerProof, PqKeyOwnerProofSystem};
	use frame_support::traits::KeyOwnerProofSystem;
	use sp_core::crypto::KeyTypeId;
	use sp_session::MembershipProof;
	use sp_std::vec;

	/// Mock proof system: identity is the validator alone. The session lives only in the proof,
	/// so a session mismatch can only be caught by the explicit check in `check_proof`.
	struct MockProof;
	type Id = u8;

	impl KeyOwnerProofSystem<(KeyTypeId, sp_consensus_babe::AuthorityId)> for MockProof {
		type Proof = MembershipProof;
		type IdentificationTuple = Id;

		fn prove(key: (KeyTypeId, sp_consensus_babe::AuthorityId)) -> Option<Self::Proof> {
			let bytes: &[u8] = key.1.as_ref();
			Some(MembershipProof {
				session: bytes[1] as u32,
				trie_nodes: vec![vec![bytes[0]]],
				validator_count: 4,
			})
		}

		fn check_proof(
			_key: (KeyTypeId, sp_consensus_babe::AuthorityId),
			proof: Self::Proof,
		) -> Option<Self::IdentificationTuple> {
			Some(proof.trie_nodes[0][0])
		}
	}

	impl KeyOwnerProofSystem<(KeyTypeId, AuthorityId)> for MockProof {
		type Proof = MembershipProof;
		type IdentificationTuple = Id;

		fn prove(key: (KeyTypeId, AuthorityId)) -> Option<Self::Proof> {
			let bytes: &[u8] = key.1.as_ref();
			Some(MembershipProof {
				session: bytes[1] as u32,
				trie_nodes: vec![vec![bytes[0]]],
				validator_count: 4,
			})
		}

		fn check_proof(
			_key: (KeyTypeId, AuthorityId),
			proof: Self::Proof,
		) -> Option<Self::IdentificationTuple> {
			Some(proof.trie_nodes[0][0])
		}
	}

	type System = PqKeyOwnerProofSystem<MockProof>;

	fn proof(validator: u8, session: u8) -> PqKeyOwnerProof {
		let mut pq = sp_std::vec![0u8; <AuthorityId as ByteArray>::LEN];
		pq[0] = validator;
		pq[1] = session;
		PqKeyOwnerProof {
			babe: MembershipProof {
				session: session as u32,
				trie_nodes: vec![vec![validator]],
				validator_count: 4,
			},
			pq_key: Box::new(AuthorityId::try_from(&pq[..]).unwrap()),
			pq: MembershipProof {
				session: session as u32,
				trie_nodes: vec![vec![validator]],
				validator_count: 4,
			},
		}
	}

	#[test]
	fn same_validator_and_session_proof_passes() {
		let p = proof(1, 2);
		let result = System::check_proof(
			(
				sp_consensus_babe::KEY_TYPE,
				sp_consensus_babe::AuthorityId::try_from(&[0u8; 32][..]).unwrap(),
			),
			p,
		);
		assert_eq!(result, Some(1));
	}

	#[test]
	fn pq_proof_for_another_validator_is_rejected() {
		let mut p = proof(1, 2);
		p.pq.trie_nodes = vec![vec![2]];
		assert!(System::check_proof(
			(
				sp_consensus_babe::KEY_TYPE,
				sp_consensus_babe::AuthorityId::try_from(&[0u8; 32][..]).unwrap()
			),
			p,
		)
		.is_none());
	}

	#[test]
	fn pq_session_mismatch_is_rejected() {
		let mut p = proof(1, 2);
		p.pq.session = 3;
		assert!(System::check_proof(
			(
				sp_consensus_babe::KEY_TYPE,
				sp_consensus_babe::AuthorityId::try_from(&[0u8; 32][..]).unwrap()
			),
			p,
		)
		.is_none());
	}
}
