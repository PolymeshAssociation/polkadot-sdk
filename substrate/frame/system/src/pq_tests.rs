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
//! Tests of the post-quantum account-key registry (`AccountKeys`) and of signature checking
//! against it, with a mock runtime whose account ids are `AccountId32`.

use crate::{self as frame_system, *};
use frame_support::{assert_noop, assert_ok, derive_impl};
use sp_core::{crypto::Pair as _, ml_dsa65, sr25519};
use sp_runtime::{
	generic,
	pq::*,
	traits::{Checkable, IdentifyAccount, IdentityLookup},
	transaction_validity::{InvalidTransaction, TransactionValidityError},
	AccountId32, BuildStorage, MultiSignature, MultiSigner,
};

type Block = mocking::MockBlock<Test>;

frame_support::construct_runtime!(
	pub enum Test
	{
		System: frame_system,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl Config for Test {
	type Block = Block;
	type AccountId = AccountId32;
	type Lookup = IdentityLookup<AccountId32>;
}

type Xt = generic::UncheckedExtrinsic<AccountId32, RuntimeCall, PqMultiSignature, ()>;

fn new_test_ext() -> sp_io::TestExternalities {
	let mut ext: sp_io::TestExternalities =
		RuntimeGenesisConfig::default().build_storage().unwrap().into();
	ext.execute_with(|| System::set_block_number(1));
	ext
}

fn call() -> RuntimeCall {
	RuntimeCall::System(Call::remark { remark: vec![1, 2, 3] })
}

/// The bytes a transaction signature signs (what `Checkable` verifies).
fn payload() -> Vec<u8> {
	generic::SignedPayload::<RuntimeCall, ()>::new(call(), ())
		.unwrap()
		.using_encoded(|p| p.to_vec())
}

fn check(who: &AccountId32, signature: PqMultiSignature) -> Result<(), TransactionValidityError> {
	Xt::new_signed(call(), who.clone(), signature, ())
		.check(&ChainContext::<Test>::default())
		.map(|_| ())
}

fn sr(seed: &str) -> sr25519::Pair {
	sr25519::Pair::from_string(seed, None).unwrap()
}

fn md(seed: &str) -> ml_dsa65::Pair {
	ml_dsa65::Pair::from_string(seed, None).unwrap()
}

fn classical_id(pair: &sr25519::Pair) -> AccountId32 {
	MultiSigner::from(pair.public()).into_account()
}

fn classical_sig(pair: &sr25519::Pair) -> PqMultiSignature {
	MultiSignature::from(pair.sign(&payload())).into()
}

fn pq_sig(pair: &ml_dsa65::Pair, who: &AccountId32, include_key: bool) -> PqMultiSignature {
	let key_hash = PqMultiSigner::from(pair.public()).key_hash();
	let m = pq_signed_message(PQ_TX_DOMAIN, who, include_key, &key_hash, &payload());
	SignatureWithKey { public: include_key.then(|| pair.public()), signature: pair.sign(&m) }.into()
}

fn hybrid_key(ec: &sr25519::Pair, pq: &ml_dsa65::Pair) -> HybridKey {
	HybridKey { ec: EcPublicKey::Sr25519(ec.public()), pq: pq.public().into() }
}

fn hybrid_sig(ec: &sr25519::Pair, pq: &ml_dsa65::Pair) -> PqMultiSignature {
	let key = hybrid_key(ec, pq);
	let pq_half = pq.sign(&key.pq_message(&key.account_id(), &payload()));
	HybridSignature { ec: EcSignature::Sr25519(ec.sign(&payload())), pq: pq_half.into() }.into()
}

fn proof(pair: &ml_dsa65::Pair, key: &PqMultiSigner, who: &AccountId32) -> PqSignature {
	pair.sign(&key.upgrade_message(who)).into()
}

const BAD_PROOF: Result<(), TransactionValidityError> =
	Err(TransactionValidityError::Invalid(InvalidTransaction::BadProof));

#[test]
fn classical_account_upgrades_to_a_single_pq_key() {
	new_test_ext().execute_with(|| {
		let (ec, pq) = (sr("//Alice"), md("//Alice"));
		let who = classical_id(&ec);
		assert_ok!(check(&who, classical_sig(&ec)));
		assert_eq!(check(&who, pq_sig(&pq, &who, false)), BAD_PROOF);

		let key = PqMultiSigner::from(pq.public());
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(who.clone()),
			key.clone(),
			proof(&pq, &key, &who),
		));
		System::assert_last_event(
			Event::AccountKeyUpgraded { account: who.clone(), key_hash: key.key_hash() }.into(),
		);
		assert_eq!(System::account_key(&who), Some(key.clone()));

		// Only the registered key signs now.
		assert_eq!(check(&who, classical_sig(&ec)), BAD_PROOF);
		assert_ok!(check(&who, pq_sig(&pq, &who, false)));
		assert_ok!(check(&who, pq_sig(&pq, &who, true)));
		assert_eq!(check(&who, pq_sig(&md("//Bob"), &who, false)), BAD_PROOF);
		assert_eq!(check(&who, pq_sig(&md("//Bob"), &who, true)), BAD_PROOF);

		// One-way.
		assert_noop!(
			System::upgrade_account_key(
				RuntimeOrigin::signed(who.clone()),
				key.clone(),
				proof(&pq, &key, &who),
			),
			Error::<Test>::AccountKeyAlreadyRegistered
		);
	});
}

#[test]
fn reaping_keeps_the_account_key() {
	new_test_ext().execute_with(|| {
		let (ec, pq) = (sr("//Alice"), md("//Alice"));
		let who = classical_id(&ec);
		System::inc_providers(&who);
		let key = PqMultiSigner::from(pq.public());
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(who.clone()),
			key.clone(),
			proof(&pq, &key, &who),
		));
		assert_ok!(System::dec_providers(&who));
		assert!(!System::account_exists(&who));
		assert_eq!(System::account_key(&who), Some(key));
		assert_eq!(check(&who, classical_sig(&ec)), BAD_PROOF);
		assert_ok!(check(&who, pq_sig(&pq, &who, false)));
	});
}

#[test]
fn classical_account_upgrades_to_a_hybrid_key() {
	new_test_ext().execute_with(|| {
		let (ec, pq) = (sr("//Alice"), md("//Alice"));
		let who = classical_id(&ec);
		let key = PqMultiSigner::from(hybrid_key(&ec, &pq));
		assert_eq!(check(&who, hybrid_sig(&ec, &pq)), BAD_PROOF);
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(who.clone()),
			key.clone(),
			proof(&pq, &key, &who),
		));
		assert_ok!(check(&who, hybrid_sig(&ec, &pq)));
		// The classical half alone, or the PQ key alone, are not enough.
		assert_eq!(check(&who, classical_sig(&ec)), BAD_PROOF);
		assert_eq!(check(&who, pq_sig(&pq, &who, false)), BAD_PROOF);
	});
}

#[test]
fn invalid_upgrades_are_rejected() {
	new_test_ext().execute_with(|| {
		let (ec, pq) = (sr("//Alice"), md("//Alice"));
		let who = classical_id(&ec);
		let origin = || RuntimeOrigin::signed(who.clone());
		let key = PqMultiSigner::from(pq.public());

		// Proofs by another key, or for another account.
		let bob = classical_id(&sr("//Bob"));
		for bad in [proof(&md("//Bob"), &key, &who), proof(&pq, &key, &bob)] {
			assert_noop!(
				System::upgrade_account_key(origin(), key.clone(), bad),
				Error::<Test>::InvalidAccountKeyProof
			);
		}
		// A hybrid key for another account, or a classical key.
		let bobs_hybrid = PqMultiSigner::from(hybrid_key(&sr("//Bob"), &pq));
		assert_noop!(
			System::upgrade_account_key(
				origin(),
				bobs_hybrid.clone(),
				proof(&pq, &bobs_hybrid, &who)
			),
			Error::<Test>::AccountKeyNotUpgradable
		);
		let classical = PqMultiSigner::from(MultiSigner::from(ec.public()));
		assert_noop!(
			System::upgrade_account_key(origin(), classical, proof(&pq, &key, &who)),
			Error::<Test>::AccountKeyNotUpgradable
		);
		// Ethereum-derived and native PQ accounts.
		let mut eth = [0xEE; 32];
		eth[..20].copy_from_slice(&[7; 20]);
		let native = key.clone().into_account();
		for id in [AccountId32::from(eth), native] {
			assert_noop!(
				System::upgrade_account_key(
					RuntimeOrigin::signed(id.clone()),
					key.clone(),
					proof(&pq, &key, &id),
				),
				Error::<Test>::AccountKeyNotUpgradable
			);
		}
		// A key anyone can sign for.
		let degenerate = PqMultiSigner::from(ml_dsa65::Public::from_raw([0; 1952]));
		assert_noop!(
			System::upgrade_account_key(origin(), degenerate, proof(&pq, &key, &who)),
			Error::<Test>::DegenerateAccountKey
		);
	});
}

#[test]
fn native_account_registers_its_key() {
	new_test_ext().execute_with(|| {
		let pq = md("//Alice");
		let key = PqMultiSigner::from(pq.public());
		let who = key.clone().into_account();
		assert_ok!(check(&who, pq_sig(&pq, &who, true)));
		assert_eq!(check(&who, pq_sig(&pq, &who, false)), BAD_PROOF);
		assert_eq!(check(&who, classical_sig(&sr("//Alice"))), BAD_PROOF);

		assert_noop!(
			System::register_account_key(
				RuntimeOrigin::signed(who.clone()),
				md("//Bob").public().into()
			),
			Error::<Test>::AccountKeyNotForAccount
		);
		assert_noop!(
			System::register_account_key(
				RuntimeOrigin::signed(classical_id(&sr("//Alice"))),
				key.clone()
			),
			Error::<Test>::NotNativePqAccount
		);
		assert_ok!(System::register_account_key(RuntimeOrigin::signed(who.clone()), key.clone()));
		System::assert_last_event(
			Event::AccountKeyRegistered { account: who.clone(), key_hash: key.key_hash() }.into(),
		);
		assert_ok!(check(&who, pq_sig(&pq, &who, false)));
		assert_ok!(check(&who, pq_sig(&pq, &who, true)));
	});
}
