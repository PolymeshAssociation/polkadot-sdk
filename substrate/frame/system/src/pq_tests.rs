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
use core::cell::RefCell;
use frame_support::{
	assert_noop, assert_ok, derive_impl,
	traits::{Consideration, Footprint},
	weights::constants::RocksDbWeight,
};
use sp_core::{crypto::Pair as _, ml_dsa65, sr25519};
use sp_runtime::{
	generic,
	pq::*,
	traits::{Checkable, IdentifyAccount, IdentityLookup},
	transaction_validity::{InvalidTransaction, TransactionValidityError},
	AccountId32, BuildStorage, MultiSignature, MultiSigner, TokenError,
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
	type DbWeight = RocksDbWeight;
	type AccountKeyConsideration = TestDeposit;
}

thread_local! {
	/// The bytes each account holds as account-key deposits.
	static HELD: RefCell<Vec<(AccountId32, u64)>> = RefCell::new(Vec::new());
}

/// The account that can't pay a deposit.
fn poor() -> AccountId32 {
	classical_id(&sr("//Poor"))
}

fn held(who: &AccountId32) -> u64 {
	HELD.with(|h| h.borrow().iter().filter(|(a, _)| a == who).map(|(_, n)| n).sum())
}

/// A deposit of one unit per byte of the key, which [`poor`] can't pay.
#[derive(Clone, PartialEq, Eq, Debug, Encode, Decode, MaxEncodedLen, scale_info::TypeInfo)]
pub struct TestDeposit(u64);

impl Consideration<AccountId32, Footprint> for TestDeposit {
	fn new(who: &AccountId32, new: Footprint) -> Result<Self, DispatchError> {
		if *who == poor() {
			return Err(TokenError::FundsUnavailable.into());
		}
		HELD.with(|h| h.borrow_mut().push((who.clone(), new.size)));
		Ok(Self(new.size))
	}
	fn update(self, who: &AccountId32, new: Footprint) -> Result<Self, DispatchError> {
		self.drop(who)?;
		Self::new(who, new)
	}
	fn drop(self, who: &AccountId32) -> Result<(), DispatchError> {
		HELD.with(|h| h.borrow_mut().retain(|(a, _)| a != who));
		Ok(())
	}
	#[cfg(feature = "runtime-benchmarks")]
	fn ensure_successful(_: &AccountId32, _: Footprint) {}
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
	check_weight(who, signature).map(|_| ())
}

/// Check a signed transaction; its extra signature weight.
fn check_weight(
	who: &AccountId32,
	signature: PqMultiSignature,
) -> Result<Weight, TransactionValidityError> {
	Xt::new_signed(call(), who.clone(), signature, ())
		.check(&ChainContext::<Test>::default())
		.map(|xt| xt.extra_signature_weight)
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

#[test]
fn upgrades_take_a_deposit() {
	new_test_ext().execute_with(|| {
		let (ec, pq) = (sr("//Alice"), md("//Alice"));
		let id = classical_id(&ec);
		let key = PqMultiSigner::from(pq.public());
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(id.clone()),
			key.clone(),
			proof(&pq, &key, &id)
		));
		assert_eq!(held(&id), key.encoded_size() as u64);
		assert_eq!(
			AccountKeyDeposits::<Test>::get(&id),
			Some(TestDeposit(key.encoded_size() as u64))
		);

		// Without the deposit, no upgrade.
		let poor = poor();
		let key = PqMultiSigner::from(md("//Poor").public());
		assert_noop!(
			System::upgrade_account_key(
				RuntimeOrigin::signed(poor.clone()),
				key.clone(),
				proof(&md("//Poor"), &key, &poor)
			),
			TokenError::FundsUnavailable
		);
		assert!(AccountKeys::<Test>::get(&poor).is_none());

		// A native account's registration takes one too.
		let pq = md("//Bob");
		let native = PqMultiSigner::from(pq.public()).into_account();
		assert_ok!(System::register_account_key(
			RuntimeOrigin::signed(native.clone()),
			pq.public().into()
		));
		assert_eq!(held(&native), PqMultiSigner::from(pq.public()).encoded_size() as u64);
	});
}

#[test]
fn signature_checks_are_weighed() {
	new_test_ext().execute_with(|| {
		use crate::verify_weights::{host, in_runtime, WeightInfo};
		type W = <Test as Config>::VerifyWeightInfo;
		type Host = host::SubstrateWeight<()>;
		type InRuntime = in_runtime::SubstrateWeight<()>;
		let read = RocksDbWeight::get().reads(1);
		// The default weights follow the verifier `sp-runtime` was built with.
		let expected = if sp_runtime::pq::RUNTIME_VERIFY {
			InRuntime::verify_ml_dsa65()
		} else {
			Host::verify_ml_dsa65()
		};
		assert_eq!(W::verify_ml_dsa65(), expected);
		assert!(InRuntime::verify_ml_dsa65().ref_time() > Host::verify_ml_dsa65().ref_time());
		let ml_dsa65 = W::verify_ml_dsa65().saturating_sub(W::verify_sr25519());
		assert!(ml_dsa65.ref_time() > 0);

		// A classical signature: only the account-key read (to reject upgraded accounts).
		let ec = sr("//Alice");
		assert_eq!(check_weight(&classical_id(&ec), classical_sig(&ec)), Ok(read));

		// A native PQ signature with its key: only the ML-DSA-65 check (the key itself proves
		// the account, so the registry isn't read).
		let pq = md("//Bob");
		let native = PqMultiSigner::from(pq.public()).into_account();
		assert_eq!(check_weight(&native, pq_sig(&pq, &native, true)), Ok(ml_dsa65));
		// Without its key: the check and the registry read.
		assert_ok!(System::register_account_key(
			RuntimeOrigin::signed(native.clone()),
			pq.public().into()
		));
		assert_eq!(check_weight(&native, pq_sig(&pq, &native, false)), Ok(ml_dsa65 + read));

		// A hybrid signature: only its PQ half is extra.
		let pq = md("//Alice");
		let id = classical_id(&ec);
		let key = PqMultiSigner::from(hybrid_key(&ec, &pq));
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(id.clone()),
			key.clone(),
			proof(&pq, &key, &id)
		));
		assert_eq!(check_weight(&id, hybrid_sig(&ec, &pq)), Ok(ml_dsa65 + read));

		// The weight is part of the extrinsic's extension weight.
		let xt = Xt::new_signed(call(), id.clone(), hybrid_sig(&ec, &pq), ())
			.check(&ChainContext::<Test>::default())
			.unwrap();
		assert_eq!(xt.extension_weight(), ml_dsa65 + read);
	});
}

/// SLH-DSA (hash-based) keys work like the other post-quantum schemes: native accounts, key
/// registration, single-key and hybrid upgrades, and their weights.
#[cfg(all(
	feature = "slh-dsa-sha2-128s",
	feature = "slh-dsa-sha2-192s",
	feature = "slh-dsa-sha2-256s"
))]
mod slh_dsa {
	use super::*;
	use crate::verify_weights::WeightInfo;
	use sp_core::{slh_dsa_sha2_128s, slh_dsa_sha2_192s, slh_dsa_sha2_256s, Pair};
	use sp_runtime::pq::signing;

	type W = <Test as Config>::VerifyWeightInfo;

	fn single_sig<P>(pair: &P, who: &AccountId32, include_key: bool) -> PqMultiSignature
	where
		P: Pair,
		P::Public: Into<PqPublicKey>,
		SignatureWithKey<P::Public, P::Signature>: Into<PqMultiSignature>,
	{
		signing::sign(pair, who, &payload(), include_key)
	}

	/// A native account, an upgrade to a single key and an upgrade to a hybrid key, each signing
	/// and charged `verify` less the sr25519 check.
	fn accounts_work<P>(seed: impl Fn(&str) -> P, verify: Weight)
	where
		P: Pair,
		P::Public: Into<PqPublicKey>,
		P::Signature: Into<PqSignature>,
		SignatureWithKey<P::Public, P::Signature>: Into<PqMultiSignature>,
	{
		let extra = verify.saturating_sub(W::verify_sr25519());
		let read = RocksDbWeight::get().reads(1);
		assert!(extra.ref_time() > 0);

		let pq = seed("//Bob");
		let key = PqMultiSigner::from(pq.public().into());
		let native = key.clone().into_account();
		assert!(is_pq_account_id(&native));
		assert_eq!(check_weight(&native, single_sig(&pq, &native, true)), Ok(extra));
		assert_eq!(check(&native, single_sig(&pq, &native, false)), BAD_PROOF);
		assert_ok!(System::register_account_key(RuntimeOrigin::signed(native.clone()), key));
		assert_eq!(check_weight(&native, single_sig(&pq, &native, false)), Ok(extra + read));

		let (ec, pq) = (sr("//Alice"), seed("//Alice"));
		let who = classical_id(&ec);
		let key = PqMultiSigner::from(pq.public().into());
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(who.clone()),
			key.clone(),
			signing::upgrade_proof(&pq, &key, &who),
		));
		assert_eq!(check(&who, classical_sig(&ec)), BAD_PROOF);
		assert_eq!(check_weight(&who, single_sig(&pq, &who, false)), Ok(extra + read));
		assert_eq!(check(&who, single_sig(&seed("//Charlie"), &who, false)), BAD_PROOF);

		let hybrid = signing::HybridPair::new(sr("//Dave"), seed("//Dave"));
		let who = hybrid.account_id();
		assert_ok!(System::upgrade_account_key(
			RuntimeOrigin::signed(who.clone()),
			hybrid.signer(),
			hybrid.upgrade_proof(),
		));
		let sig = hybrid.sign(&payload());
		assert_eq!(check_weight(&who, sig), Ok(extra + read));
		assert_eq!(check(&who, classical_sig(&sr("//Dave"))), BAD_PROOF);
	}

	#[test]
	fn accounts_of_every_set() {
		new_test_ext().execute_with(|| {
			accounts_work(
				|s| slh_dsa_sha2_128s::Pair::from_string(s, None).unwrap(),
				W::verify_slh_dsa_sha2_128s(),
			)
		});
		new_test_ext().execute_with(|| {
			accounts_work(
				|s| slh_dsa_sha2_192s::Pair::from_string(s, None).unwrap(),
				W::verify_slh_dsa_sha2_192s(),
			)
		});
		new_test_ext().execute_with(|| {
			accounts_work(
				|s| slh_dsa_sha2_256s::Pair::from_string(s, None).unwrap(),
				W::verify_slh_dsa_sha2_256s(),
			)
		});
	}
}
