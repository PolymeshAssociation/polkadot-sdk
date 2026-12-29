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

//! Frame System benchmarks.

use alloc::{vec, vec::Vec};
use codec::Encode;
use frame_benchmarking::v2::*;
use frame_support::{dispatch::DispatchClass, storage, traits::Get};
use frame_system::{Call, Pallet as System, RawOrigin};
use sp_core::storage::well_known_keys;
use sp_runtime::traits::Hash;

pub struct Pallet<T: Config>(System<T>);

/// The post-quantum benchmarks' setup: keys and signatures made with the keystore host
/// functions. Each returns `BenchmarkError::Skip` when its scheme (or `pq`) is not enabled, so the
/// benchmarks exist with every set of features and `frame-system`'s default weights apply to the
/// skipped ones.
pub(crate) mod pq {
	use super::*;
	use alloc::boxed::Box;

	/// A check to benchmark.
	pub type Check = Box<dyn FnOnce()>;

	#[cfg(feature = "pq")]
	mod enabled {
		use super::*;
		use codec::Decode;
		use frame_support::traits::{Consideration, Footprint};
		use sp_runtime::pq::{EcPublicKey, HybridKey, PqMultiSigner, PqPublicKey, PqSignature};

		const KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"bnch");

		/// A message as long as the longest a transaction signature signs: the post-quantum
		/// domain, account id, key flag and key hash, then a payload hashed down to 256 bytes
		/// at most.
		fn message() -> Vec<u8> {
			vec![1u8; 20 + 32 + 1 + 32 + 256]
		}

		fn sign(public: &PqPublicKey, msg: &[u8]) -> PqSignature {
			use sp_io::crypto as c;
			match public {
				#[cfg(feature = "ml-dsa-44")]
				PqPublicKey::MlDsa44(p) => c::ml_dsa44_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "ml-dsa-65")]
				PqPublicKey::MlDsa65(p) => c::ml_dsa65_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "ml-dsa-87")]
				PqPublicKey::MlDsa87(p) => c::ml_dsa87_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "fn-dsa-512")]
				PqPublicKey::FnDsa512(p) => c::fn_dsa512_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "fn-dsa-1024")]
				PqPublicKey::FnDsa1024(p) => c::fn_dsa1024_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "slh-dsa-sha2-128s")]
				PqPublicKey::SlhDsaSha2_128s(p) => c::slh_dsa_sha2_128s_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "slh-dsa-sha2-192s")]
				PqPublicKey::SlhDsaSha2_192s(p) => c::slh_dsa_sha2_192s_sign(KEY_TYPE, p, msg).unwrap().into(),
				#[cfg(feature = "slh-dsa-sha2-256s")]
				PqPublicKey::SlhDsaSha2_256s(p) => c::slh_dsa_sha2_256s_sign(KEY_TYPE, p, msg).unwrap().into(),
			}
		}

		/// A new keystore key of the scheme with crypto type `id`, if enabled.
		fn generate(id: [u8; 4]) -> Option<PqPublicKey> {
			use sp_io::crypto as c;
			match &id {
				#[cfg(feature = "ml-dsa-44")]
				b"md44" => Some(c::ml_dsa44_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "ml-dsa-65")]
				b"md65" => Some(c::ml_dsa65_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "ml-dsa-87")]
				b"md87" => Some(c::ml_dsa87_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "fn-dsa-512")]
				b"fn51" => Some(c::fn_dsa512_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "fn-dsa-1024")]
				b"fn1k" => Some(c::fn_dsa1024_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "slh-dsa-sha2-128s")]
				b"sh1s" => Some(c::slh_dsa_sha2_128s_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "slh-dsa-sha2-192s")]
				b"sh3s" => Some(c::slh_dsa_sha2_192s_generate(KEY_TYPE, None).into()),
				#[cfg(feature = "slh-dsa-sha2-256s")]
				b"sh5s" => Some(c::slh_dsa_sha2_256s_generate(KEY_TYPE, None).into()),
				_ => None,
			}
		}

		/// A new keystore key of the slowest enabled scheme (by verification time, with host
		/// functions or in the runtime).
		fn slowest_key() -> PqPublicKey {
			[*b"sh5s", *b"sh3s", *b"sh1s", *b"md87", *b"md65", *b"md44", *b"fn1k", *b"fn51"]
				.into_iter()
				.find_map(generate)
				.expect("`pq` enables a scheme")
		}

		/// A new keystore key of the enabled scheme with the largest public key.
		fn largest_key() -> PqPublicKey {
			[*b"md87", *b"md65", *b"fn1k", *b"md44", *b"fn51", *b"sh5s", *b"sh3s", *b"sh1s"]
				.into_iter()
				.find_map(generate)
				.expect("`pq` enables a scheme")
		}

		fn account<T: frame_system::Config>(
			id: &sp_runtime::AccountId32,
		) -> Result<T::AccountId, BenchmarkError> {
			T::AccountId::decode(&mut &id.encode()[..])
				.map_err(|_| BenchmarkError::Stop("account keys need 32-byte account ids"))
		}

		pub fn verify_sr25519() -> Result<Check, BenchmarkError> {
			let public = sp_io::crypto::sr25519_generate(KEY_TYPE, None);
			let msg = message();
			let sig = sp_io::crypto::sr25519_sign(KEY_TYPE, &public, &msg).unwrap();
			Ok(Box::new(move || assert!(sp_io::crypto::sr25519_verify(&sig, &msg, &public))))
		}

		/// Verify with `sp-core`'s implementation compiled into the runtime (`in_runtime`), or
		/// with the `sp-io` host function: the two ways `PqPublicKey::verify` can verify
		/// (`sp_runtime::pq::RUNTIME_VERIFY`), whichever this runtime was built with.
		fn verify_with(
			public: &PqPublicKey,
			sig: &PqSignature,
			msg: &[u8],
			in_runtime: bool,
		) -> bool {
			macro_rules! verify {
				($scheme:ident, $host:ident, $k:expr, $s:expr) => {
					if in_runtime {
						sp_core::$scheme::verify($s, msg, $k)
					} else {
						sp_io::crypto::$host($s, msg, $k)
					}
				};
			}
			match (public, sig) {
				#[cfg(feature = "ml-dsa-44")]
				(PqPublicKey::MlDsa44(k), PqSignature::MlDsa44(s)) => verify!(ml_dsa44, ml_dsa44_verify, k, s),
				#[cfg(feature = "ml-dsa-65")]
				(PqPublicKey::MlDsa65(k), PqSignature::MlDsa65(s)) => verify!(ml_dsa65, ml_dsa65_verify, k, s),
				#[cfg(feature = "ml-dsa-87")]
				(PqPublicKey::MlDsa87(k), PqSignature::MlDsa87(s)) => verify!(ml_dsa87, ml_dsa87_verify, k, s),
				#[cfg(feature = "fn-dsa-512")]
				(PqPublicKey::FnDsa512(k), PqSignature::FnDsa512(s)) => {
					verify!(fn_dsa512, fn_dsa512_verify, k, s)
				},
				#[cfg(feature = "fn-dsa-1024")]
				(PqPublicKey::FnDsa1024(k), PqSignature::FnDsa1024(s)) => {
					verify!(fn_dsa1024, fn_dsa1024_verify, k, s)
				},
				#[cfg(feature = "slh-dsa-sha2-128s")]
				(PqPublicKey::SlhDsaSha2_128s(k), PqSignature::SlhDsaSha2_128s(s)) => {
					verify!(slh_dsa_sha2_128s, slh_dsa_sha2_128s_verify, k, s)
				},
				#[cfg(feature = "slh-dsa-sha2-192s")]
				(PqPublicKey::SlhDsaSha2_192s(k), PqSignature::SlhDsaSha2_192s(s)) => {
					verify!(slh_dsa_sha2_192s, slh_dsa_sha2_192s_verify, k, s)
				},
				#[cfg(feature = "slh-dsa-sha2-256s")]
				(PqPublicKey::SlhDsaSha2_256s(k), PqSignature::SlhDsaSha2_256s(s)) => {
					verify!(slh_dsa_sha2_256s, slh_dsa_sha2_256s_verify, k, s)
				},
				#[allow(unreachable_patterns)]
				_ => false,
			}
		}

		/// What checking a single-key signature that includes its key costs: hashing the key
		/// (for the signed message) and verifying, in the runtime (`in_runtime`) or with the
		/// host function.
		pub fn verify(id: [u8; 4], in_runtime: bool) -> Result<Check, BenchmarkError> {
			let public = generate(id).ok_or(BenchmarkError::Skip)?;
			let msg = message();
			let sig = sign(&public, &msg);
			Ok(Box::new(move || {
				let key_hash = PqMultiSigner::from(public.clone()).key_hash();
				assert!(verify_with(&public, &sig, &msg, in_runtime) && key_hash != [0; 32]);
			}))
		}

		/// Upgrading a classical account to a hybrid key with the slowest enabled post-quantum
		/// scheme (the upgrade proof is checked).
		pub fn upgrade_account_key<T: frame_system::Config>(
		) -> Result<(T::AccountId, Check), BenchmarkError> {
			let ec = sp_io::crypto::sr25519_generate(KEY_TYPE, None);
			let pq_key = slowest_key();
			let key =
				PqMultiSigner::from(HybridKey { ec: EcPublicKey::Sr25519(ec), pq: pq_key.clone() });
			let id = sp_runtime::AccountId32::from(ec.0);
			let who = account::<T>(&id)?;
			let proof = sign(&pq_key, &key.upgrade_message(&id));
			T::AccountKeyConsideration::ensure_successful(&who, Footprint::from_encodable(&key));
			let origin = who.clone();
			let check: Check = Box::new(move || {
				assert!(frame_system::Pallet::<T>::upgrade_account_key(
					RawOrigin::Signed(origin).into(),
					key,
					proof
				)
				.is_ok())
			});
			Ok((who, check))
		}

		/// Registering the largest key of a native account (registering doesn't verify).
		pub fn register_account_key<T: frame_system::Config>(
		) -> Result<(T::AccountId, Check), BenchmarkError> {
			let key = PqMultiSigner::from(largest_key());
			let id = sp_runtime::traits::IdentifyAccount::into_account(key.clone());
			let who = account::<T>(&id)?;
			T::AccountKeyConsideration::ensure_successful(&who, Footprint::from_encodable(&key));
			let origin = who.clone();
			let check: Check = Box::new(move || {
				assert!(frame_system::Pallet::<T>::register_account_key(
					RawOrigin::Signed(origin).into(),
					key
				)
				.is_ok())
			});
			Ok((who, check))
		}

		pub fn has_key<T: frame_system::Config>(who: &T::AccountId) -> bool {
			frame_system::AccountKeys::<T>::contains_key(who)
		}
	}
	#[cfg(feature = "pq")]
	pub use enabled::*;

	#[cfg(not(feature = "pq"))]
	mod disabled {
		use super::*;
		pub fn verify_sr25519() -> Result<Check, BenchmarkError> {
			Err(BenchmarkError::Skip)
		}
		pub fn verify(_: [u8; 4], _: bool) -> Result<Check, BenchmarkError> {
			Err(BenchmarkError::Skip)
		}
		pub fn upgrade_account_key<T: frame_system::Config>(
		) -> Result<(T::AccountId, Check), BenchmarkError> {
			Err(BenchmarkError::Skip)
		}
		pub fn register_account_key<T: frame_system::Config>(
		) -> Result<(T::AccountId, Check), BenchmarkError> {
			Err(BenchmarkError::Skip)
		}
		pub fn has_key<T: frame_system::Config>(_: &T::AccountId) -> bool {
			false
		}
	}
	#[cfg(not(feature = "pq"))]
	pub use disabled::*;
}

pub trait Config: frame_system::Config {
	/// Adds ability to the Runtime to test against their sample code.
	///
	/// Default is `../res/kitchensink_runtime.compact.compressed.wasm`.
	fn prepare_set_code_data() -> Vec<u8> {
		include_bytes!("../res/kitchensink_runtime.compact.compressed.wasm").to_vec()
	}

	/// Adds ability to the Runtime to prepare/initialize before running benchmark `set_code`.
	fn setup_set_code_requirements(_code: &Vec<u8>) -> Result<(), BenchmarkError> {
		Ok(())
	}

	/// Adds ability to the Runtime to do custom validation after benchmark.
	///
	/// Default is checking for `CodeUpdated` event .
	fn verify_set_code() {
		let code = Self::prepare_set_code_data();
		let hash = Self::Hashing::hash(&code);
		let want: Self::RuntimeEvent = frame_system::Event::<Self>::CodeUpdated { hash }.into();

		System::<Self>::assert_last_event(want);
	}

	/// Wraps `calls` into one call, such as `utility.batch`.
	///
	/// The `decode_extrinsic` benchmark decodes it as the worst case per byte. With `None`, it
	/// decodes `system.kill_storage` with a list of empty keys.
	fn batch_call(_calls: Vec<Self::RuntimeCall>) -> Option<Self::RuntimeCall> {
		None
	}
}

#[benchmarks]
mod benchmarks {
	use super::*;

	#[benchmark]
	fn remark(
		b: Linear<0, { *T::BlockLength::get().max.get(DispatchClass::Normal) as u32 }>,
	) -> Result<(), BenchmarkError> {
		let remark_message = vec![1; b as usize];
		let caller = whitelisted_caller();

		#[extrinsic_call]
		remark(RawOrigin::Signed(caller), remark_message);

		Ok(())
	}

	#[benchmark]
	fn remark_with_event(
		b: Linear<0, { *T::BlockLength::get().max.get(DispatchClass::Normal) as u32 }>,
	) -> Result<(), BenchmarkError> {
		let remark_message = vec![1; b as usize];
		let caller: T::AccountId = whitelisted_caller();
		let hash = T::Hashing::hash(&remark_message[..]);

		#[extrinsic_call]
		remark_with_event(RawOrigin::Signed(caller.clone()), remark_message);

		System::<T>::assert_last_event(
			frame_system::Event::<T>::Remarked { sender: caller, hash }.into(),
		);
		Ok(())
	}

	#[benchmark]
	fn set_heap_pages() -> Result<(), BenchmarkError> {
		#[extrinsic_call]
		set_heap_pages(RawOrigin::Root, Default::default());

		Ok(())
	}

	#[benchmark]
	fn set_code() -> Result<(), BenchmarkError> {
		let runtime_blob = T::prepare_set_code_data();
		T::setup_set_code_requirements(&runtime_blob)?;

		#[extrinsic_call]
		set_code(RawOrigin::Root, runtime_blob);

		T::verify_set_code();
		Ok(())
	}

	#[benchmark(extra)]
	fn set_code_without_checks() -> Result<(), BenchmarkError> {
		// Assume Wasm ~4MB
		let code = vec![1; 4_000_000 as usize];
		T::setup_set_code_requirements(&code)?;

		#[block]
		{
			System::<T>::set_code_without_checks(RawOrigin::Root.into(), code)?;
		}

		let code = storage::unhashed::get_raw(well_known_keys::CODE).ok_or("Code not stored.")?;
		assert_eq!(code.len(), 4_000_000 as usize);
		Ok(())
	}

	#[benchmark(skip_meta)]
	fn set_storage(i: Linear<0, { 1_000 }>) -> Result<(), BenchmarkError> {
		// Set up i items to add
		let mut items = Vec::new();
		for j in 0..i {
			let hash = (i, j).using_encoded(T::Hashing::hash).as_ref().to_vec();
			items.push((hash.clone(), hash.clone()));
		}

		let items_to_verify = items.clone();

		#[extrinsic_call]
		set_storage(RawOrigin::Root, items);

		// Verify that they're actually in the storage.
		for (item, _) in items_to_verify {
			let value = storage::unhashed::get_raw(&item).ok_or("No value stored")?;
			assert_eq!(value, *item);
		}
		Ok(())
	}

	#[benchmark(skip_meta)]
	fn kill_storage(i: Linear<0, { 1_000 }>) -> Result<(), BenchmarkError> {
		// Add i items to storage
		let mut items = Vec::with_capacity(i as usize);
		for j in 0..i {
			let hash = (i, j).using_encoded(T::Hashing::hash).as_ref().to_vec();
			storage::unhashed::put_raw(&hash, &hash);
			items.push(hash);
		}

		// Verify that they're actually in the storage.
		for item in &items {
			let value = storage::unhashed::get_raw(item).ok_or("No value stored")?;
			assert_eq!(value, *item);
		}

		let items_to_verify = items.clone();

		#[extrinsic_call]
		kill_storage(RawOrigin::Root, items);

		// Verify that they're not in the storage anymore.
		for item in items_to_verify {
			assert!(storage::unhashed::get_raw(&item).is_none());
		}
		Ok(())
	}

	#[benchmark(skip_meta)]
	fn kill_prefix(p: Linear<0, { 1_000 }>) -> Result<(), BenchmarkError> {
		let prefix = p.using_encoded(T::Hashing::hash).as_ref().to_vec();
		let mut items = Vec::with_capacity(p as usize);
		// add p items that share a prefix
		for i in 0..p {
			let hash = (p, i).using_encoded(T::Hashing::hash).as_ref().to_vec();
			let key = [&prefix[..], &hash[..]].concat();
			storage::unhashed::put_raw(&key, &key);
			items.push(key);
		}

		// Verify that they're actually in the storage.
		for item in &items {
			let value = storage::unhashed::get_raw(item).ok_or("No value stored")?;
			assert_eq!(value, *item);
		}

		#[extrinsic_call]
		kill_prefix(RawOrigin::Root, prefix, p);

		// Verify that they're not in the storage anymore.
		for item in items {
			assert!(storage::unhashed::get_raw(&item).is_none());
		}
		Ok(())
	}

	#[benchmark]
	fn authorize_upgrade() -> Result<(), BenchmarkError> {
		let runtime_blob = T::prepare_set_code_data();
		T::setup_set_code_requirements(&runtime_blob)?;
		let hash = T::Hashing::hash(&runtime_blob);

		#[extrinsic_call]
		authorize_upgrade(RawOrigin::Root, hash);

		assert_eq!(System::<T>::authorized_upgrade().unwrap().code_hash(), &hash);
		Ok(())
	}

	#[benchmark]
	fn apply_authorized_upgrade() -> Result<(), BenchmarkError> {
		let runtime_blob = T::prepare_set_code_data();
		T::setup_set_code_requirements(&runtime_blob)?;
		let hash = T::Hashing::hash(&runtime_blob);
		// Will be heavier when it needs to do verification (i.e. don't use `...without_checks`).
		System::<T>::authorize_upgrade(RawOrigin::Root.into(), hash)?;

		#[extrinsic_call]
		apply_authorized_upgrade(RawOrigin::Root, runtime_blob);

		// Can't check for `CodeUpdated` in parachain upgrades. Just check that the authorization is
		// gone.
		assert!(System::<T>::authorized_upgrade().is_none());
		Ok(())
	}

	// The post-quantum benchmarks are skipped unless their scheme is enabled (see `pq`). The
	// signature verification benchmarks are in `crate::verify`.

	/// Upgrading a classical account to a hybrid key with the slowest enabled scheme.
	#[benchmark]
	fn upgrade_account_key() -> Result<(), BenchmarkError> {
		let (who, upgrade) = pq::upgrade_account_key::<T>()?;
		#[block]
		{
			upgrade();
		}
		assert!(pq::has_key::<T>(&who));
		Ok(())
	}

	/// Registering the key of a native account of the slowest enabled scheme.
	#[benchmark]
	fn register_account_key() -> Result<(), BenchmarkError> {
		let (who, register) = pq::register_account_key::<T>()?;
		#[block]
		{
			register();
		}
		assert!(pq::has_key::<T>(&who));
		Ok(())
	}

	impl_benchmark_test_suite!(Pallet, crate::mock::new_test_ext(), crate::mock::Test);
}
