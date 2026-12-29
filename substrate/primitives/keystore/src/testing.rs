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

//! Types that should only be used for testing!

use crate::{Error, Keystore, KeystorePtr};

#[cfg(feature = "bandersnatch-experimental")]
use sp_core::bandersnatch;
#[cfg(feature = "fn-dsa-1024")]
use sp_core::fn_dsa1024;
#[cfg(feature = "fn-dsa-512")]
use sp_core::fn_dsa512;
#[cfg(feature = "ml-dsa-44")]
use sp_core::ml_dsa44;
#[cfg(feature = "ml-dsa-65")]
use sp_core::ml_dsa65;
#[cfg(feature = "ml-dsa-87")]
use sp_core::ml_dsa87;
#[cfg(feature = "slh-dsa-sha2-128s")]
use sp_core::slh_dsa_sha2_128s;
#[cfg(feature = "slh-dsa-sha2-192s")]
use sp_core::slh_dsa_sha2_192s;
#[cfg(feature = "slh-dsa-sha2-256s")]
use sp_core::slh_dsa_sha2_256s;
#[cfg(feature = "bls-experimental")]
use sp_core::{
	bls381, ecdsa_bls381, proof_of_possession::ProofOfPossessionGenerator, KeccakHasher,
};
use sp_core::{
	crypto::{ByteArray, KeyTypeId, Pair, VrfSecret},
	ecdsa, ed25519, sr25519,
};

use parking_lot::RwLock;
use std::{collections::HashMap, sync::Arc};

/// A keystore implementation usable in tests.
#[derive(Default, Clone)]
pub struct MemoryKeystore {
	/// `KeyTypeId` maps to public keys and public keys map to private keys.
	keys: Arc<RwLock<HashMap<KeyTypeId, HashMap<Vec<u8>, String>>>>,
}

impl MemoryKeystore {
	/// Creates a new instance of `Self`.
	pub fn new() -> Self {
		Self::default()
	}

	/// The pair stored under `public`, if its secret URI parses and derives `public`.
	///
	/// `insert` stores whatever it is given, so like `LocalKeystore` this checks the URI on lookup.
	fn pair<T: Pair>(&self, key_type: KeyTypeId, public: &T::Public) -> Option<T> {
		self.keys.read().get(&key_type).and_then(|inner| {
			let pair = T::from_string(inner.get(public.as_slice())?, None).ok()?;
			(pair.public().as_slice() == public.as_slice()).then_some(pair)
		})
	}

	fn public_keys<T: Pair>(&self, key_type: KeyTypeId) -> Vec<T::Public> {
		self.keys
			.read()
			.get(&key_type)
			.map(|keys| {
				keys.iter()
					.filter_map(|(raw_pubkey, s)| {
						let pair = T::from_string(s, None).ok()?;
						let pubkey = pair.public();
						(pubkey.as_slice() == raw_pubkey).then_some(pubkey)
					})
					.collect()
			})
			.unwrap_or_default()
	}

	fn generate_new<T: Pair>(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<T::Public, Error> {
		match seed {
			Some(seed) => {
				let pair = T::from_string(seed, None)
					.map_err(|_| Error::ValidationError("Generates a pair.".to_owned()))?;
				self.keys
					.write()
					.entry(key_type)
					.or_default()
					.insert(pair.public().to_raw_vec(), seed.into());
				Ok(pair.public())
			},
			None => {
				let (pair, phrase, _) = T::generate_with_phrase(None);
				self.keys
					.write()
					.entry(key_type)
					.or_default()
					.insert(pair.public().to_raw_vec(), phrase);
				Ok(pair.public())
			},
		}
	}

	fn sign<T: Pair>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		msg: &[u8],
	) -> Result<Option<T::Signature>, Error> {
		let sig = self.pair::<T>(key_type, public).map(|pair| pair.sign(msg));
		Ok(sig)
	}

	fn vrf_sign<T: Pair + VrfSecret>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		data: &T::VrfSignData,
	) -> Result<Option<T::VrfSignature>, Error> {
		let sig = self.pair::<T>(key_type, public).map(|pair| pair.vrf_sign(data));
		Ok(sig)
	}

	fn vrf_pre_output<T: Pair + VrfSecret>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		input: &T::VrfInput,
	) -> Result<Option<T::VrfPreOutput>, Error> {
		let pre_output = self.pair::<T>(key_type, public).map(|pair| pair.vrf_pre_output(input));
		Ok(pre_output)
	}

	#[cfg(feature = "bls-experimental")]
	fn generate_proof_of_possession<T: Pair + ProofOfPossessionGenerator>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		owner: &[u8],
	) -> Result<Option<T::ProofOfPossession>, Error> {
		let proof_of_possession = self
			.pair::<T>(key_type, public)
			.map(|mut pair| pair.generate_proof_of_possession(owner));
		Ok(proof_of_possession)
	}
}

impl Keystore for MemoryKeystore {
	fn sr25519_public_keys(&self, key_type: KeyTypeId) -> Vec<sr25519::Public> {
		self.public_keys::<sr25519::Pair>(key_type)
	}

	fn sr25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<sr25519::Public, Error> {
		self.generate_new::<sr25519::Pair>(key_type, seed)
	}

	fn sr25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		msg: &[u8],
	) -> Result<Option<sr25519::Signature>, Error> {
		self.sign::<sr25519::Pair>(key_type, public, msg)
	}

	fn sr25519_vrf_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		data: &sr25519::vrf::VrfSignData,
	) -> Result<Option<sr25519::vrf::VrfSignature>, Error> {
		self.vrf_sign::<sr25519::Pair>(key_type, public, data)
	}

	fn sr25519_vrf_pre_output(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		input: &sr25519::vrf::VrfInput,
	) -> Result<Option<sr25519::vrf::VrfPreOutput>, Error> {
		self.vrf_pre_output::<sr25519::Pair>(key_type, public, input)
	}

	fn ed25519_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519::Public> {
		self.public_keys::<ed25519::Pair>(key_type)
	}

	fn ed25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ed25519::Public, Error> {
		self.generate_new::<ed25519::Pair>(key_type, seed)
	}

	fn ed25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &ed25519::Public,
		msg: &[u8],
	) -> Result<Option<ed25519::Signature>, Error> {
		self.sign::<ed25519::Pair>(key_type, public, msg)
	}

	fn ecdsa_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa::Public> {
		self.public_keys::<ecdsa::Pair>(key_type)
	}

	fn ecdsa_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ecdsa::Public, Error> {
		self.generate_new::<ecdsa::Pair>(key_type, seed)
	}

	fn ecdsa_sign(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8],
	) -> Result<Option<ecdsa::Signature>, Error> {
		self.sign::<ecdsa::Pair>(key_type, public, msg)
	}

	fn ecdsa_sign_prehashed(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8; 32],
	) -> Result<Option<ecdsa::Signature>, Error> {
		let sig = self.pair::<ecdsa::Pair>(key_type, public).map(|pair| pair.sign_prehashed(msg));
		Ok(sig)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_public_keys(&self, key_type: KeyTypeId) -> Vec<bandersnatch::Public> {
		self.public_keys::<bandersnatch::Pair>(key_type)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<bandersnatch::Public, Error> {
		self.generate_new::<bandersnatch::Pair>(key_type, seed)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_sign(
		&self,
		key_type: KeyTypeId,
		public: &bandersnatch::Public,
		msg: &[u8],
	) -> Result<Option<bandersnatch::Signature>, Error> {
		self.sign::<bandersnatch::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_vrf_sign(
		&self,
		key_type: KeyTypeId,
		public: &bandersnatch::Public,
		data: &bandersnatch::vrf::VrfSignData,
	) -> Result<Option<bandersnatch::vrf::VrfSignature>, Error> {
		self.vrf_sign::<bandersnatch::Pair>(key_type, public, data)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_ring_vrf_sign(
		&self,
		key_type: KeyTypeId,
		public: &bandersnatch::Public,
		data: &bandersnatch::vrf::VrfSignData,
		prover: &bandersnatch::ring_vrf::RingProver,
	) -> Result<Option<bandersnatch::ring_vrf::RingVrfSignature>, Error> {
		let sig = self
			.pair::<bandersnatch::Pair>(key_type, public)
			.map(|pair| pair.ring_vrf_sign(data, prover));
		Ok(sig)
	}

	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_vrf_pre_output(
		&self,
		key_type: KeyTypeId,
		public: &bandersnatch::Public,
		input: &bandersnatch::vrf::VrfInput,
	) -> Result<Option<bandersnatch::vrf::VrfPreOutput>, Error> {
		self.vrf_pre_output::<bandersnatch::Pair>(key_type, public, input)
	}

	#[cfg(feature = "ml-dsa-44")]
	fn ml_dsa44_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa44::Public> {
		self.public_keys::<ml_dsa44::Pair>(key_type)
	}

	#[cfg(feature = "ml-dsa-44")]
	fn ml_dsa44_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ml_dsa44::Public, Error> {
		self.generate_new::<ml_dsa44::Pair>(key_type, seed)
	}

	#[cfg(feature = "ml-dsa-44")]
	fn ml_dsa44_sign(
		&self,
		key_type: KeyTypeId,
		public: &ml_dsa44::Public,
		msg: &[u8],
	) -> Result<Option<ml_dsa44::Signature>, Error> {
		self.sign::<ml_dsa44::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "ml-dsa-65")]
	fn ml_dsa65_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa65::Public> {
		self.public_keys::<ml_dsa65::Pair>(key_type)
	}

	#[cfg(feature = "ml-dsa-65")]
	fn ml_dsa65_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ml_dsa65::Public, Error> {
		self.generate_new::<ml_dsa65::Pair>(key_type, seed)
	}

	#[cfg(feature = "ml-dsa-65")]
	fn ml_dsa65_sign(
		&self,
		key_type: KeyTypeId,
		public: &ml_dsa65::Public,
		msg: &[u8],
	) -> Result<Option<ml_dsa65::Signature>, Error> {
		self.sign::<ml_dsa65::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "ml-dsa-87")]
	fn ml_dsa87_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa87::Public> {
		self.public_keys::<ml_dsa87::Pair>(key_type)
	}

	#[cfg(feature = "ml-dsa-87")]
	fn ml_dsa87_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ml_dsa87::Public, Error> {
		self.generate_new::<ml_dsa87::Pair>(key_type, seed)
	}

	#[cfg(feature = "ml-dsa-87")]
	fn ml_dsa87_sign(
		&self,
		key_type: KeyTypeId,
		public: &ml_dsa87::Public,
		msg: &[u8],
	) -> Result<Option<ml_dsa87::Signature>, Error> {
		self.sign::<ml_dsa87::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "fn-dsa-512")]
	fn fn_dsa512_public_keys(&self, key_type: KeyTypeId) -> Vec<fn_dsa512::Public> {
		self.public_keys::<fn_dsa512::Pair>(key_type)
	}

	#[cfg(feature = "fn-dsa-512")]
	fn fn_dsa512_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<fn_dsa512::Public, Error> {
		self.generate_new::<fn_dsa512::Pair>(key_type, seed)
	}

	#[cfg(feature = "fn-dsa-512")]
	fn fn_dsa512_sign(
		&self,
		key_type: KeyTypeId,
		public: &fn_dsa512::Public,
		msg: &[u8],
	) -> Result<Option<fn_dsa512::Signature>, Error> {
		self.sign::<fn_dsa512::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "fn-dsa-1024")]
	fn fn_dsa1024_public_keys(&self, key_type: KeyTypeId) -> Vec<fn_dsa1024::Public> {
		self.public_keys::<fn_dsa1024::Pair>(key_type)
	}
	#[cfg(feature = "slh-dsa-sha2-128s")]
	fn slh_dsa_sha2_128s_public_keys(&self, key_type: KeyTypeId) -> Vec<slh_dsa_sha2_128s::Public> {
		self.public_keys::<slh_dsa_sha2_128s::Pair>(key_type)
	}
	#[cfg(feature = "slh-dsa-sha2-192s")]
	fn slh_dsa_sha2_192s_public_keys(&self, key_type: KeyTypeId) -> Vec<slh_dsa_sha2_192s::Public> {
		self.public_keys::<slh_dsa_sha2_192s::Pair>(key_type)
	}
	#[cfg(feature = "slh-dsa-sha2-256s")]
	fn slh_dsa_sha2_256s_public_keys(&self, key_type: KeyTypeId) -> Vec<slh_dsa_sha2_256s::Public> {
		self.public_keys::<slh_dsa_sha2_256s::Pair>(key_type)
	}

	#[cfg(feature = "fn-dsa-1024")]
	fn fn_dsa1024_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<fn_dsa1024::Public, Error> {
		self.generate_new::<fn_dsa1024::Pair>(key_type, seed)
	}
	#[cfg(feature = "slh-dsa-sha2-128s")]
	fn slh_dsa_sha2_128s_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<slh_dsa_sha2_128s::Public, Error> {
		self.generate_new::<slh_dsa_sha2_128s::Pair>(key_type, seed)
	}
	#[cfg(feature = "slh-dsa-sha2-192s")]
	fn slh_dsa_sha2_192s_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<slh_dsa_sha2_192s::Public, Error> {
		self.generate_new::<slh_dsa_sha2_192s::Pair>(key_type, seed)
	}
	#[cfg(feature = "slh-dsa-sha2-256s")]
	fn slh_dsa_sha2_256s_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<slh_dsa_sha2_256s::Public, Error> {
		self.generate_new::<slh_dsa_sha2_256s::Pair>(key_type, seed)
	}

	#[cfg(feature = "fn-dsa-1024")]
	fn fn_dsa1024_sign(
		&self,
		key_type: KeyTypeId,
		public: &fn_dsa1024::Public,
		msg: &[u8],
	) -> Result<Option<fn_dsa1024::Signature>, Error> {
		self.sign::<fn_dsa1024::Pair>(key_type, public, msg)
	}
	#[cfg(feature = "slh-dsa-sha2-128s")]
	fn slh_dsa_sha2_128s_sign(
		&self,
		key_type: KeyTypeId,
		public: &slh_dsa_sha2_128s::Public,
		msg: &[u8],
	) -> Result<Option<slh_dsa_sha2_128s::Signature>, Error> {
		self.sign::<slh_dsa_sha2_128s::Pair>(key_type, public, msg)
	}
	#[cfg(feature = "slh-dsa-sha2-192s")]
	fn slh_dsa_sha2_192s_sign(
		&self,
		key_type: KeyTypeId,
		public: &slh_dsa_sha2_192s::Public,
		msg: &[u8],
	) -> Result<Option<slh_dsa_sha2_192s::Signature>, Error> {
		self.sign::<slh_dsa_sha2_192s::Pair>(key_type, public, msg)
	}
	#[cfg(feature = "slh-dsa-sha2-256s")]
	fn slh_dsa_sha2_256s_sign(
		&self,
		key_type: KeyTypeId,
		public: &slh_dsa_sha2_256s::Public,
		msg: &[u8],
	) -> Result<Option<slh_dsa_sha2_256s::Signature>, Error> {
		self.sign::<slh_dsa_sha2_256s::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "bls-experimental")]
	fn bls381_public_keys(&self, key_type: KeyTypeId) -> Vec<bls381::Public> {
		self.public_keys::<bls381::Pair>(key_type)
	}

	#[cfg(feature = "bls-experimental")]
	fn bls381_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<bls381::Public, Error> {
		self.generate_new::<bls381::Pair>(key_type, seed)
	}

	#[cfg(feature = "bls-experimental")]
	fn bls381_sign(
		&self,
		key_type: KeyTypeId,
		public: &bls381::Public,
		msg: &[u8],
	) -> Result<Option<bls381::Signature>, Error> {
		self.sign::<bls381::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "bls-experimental")]
	fn bls381_generate_proof_of_possession(
		&self,
		key_type: KeyTypeId,
		public: &bls381::Public,
		owner: &[u8],
	) -> Result<Option<bls381::ProofOfPossession>, Error> {
		self.generate_proof_of_possession::<bls381::Pair>(key_type, public, owner)
	}

	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa_bls381::Public> {
		self.public_keys::<ecdsa_bls381::Pair>(key_type)
	}

	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> Result<ecdsa_bls381::Public, Error> {
		let pubkey = self.generate_new::<ecdsa_bls381::Pair>(key_type, seed)?;

		let s: String = self
			.keys
			.read()
			.get(&key_type)
			.and_then(|inner| inner.get(pubkey.as_slice()).map(|s| s.to_string()))
			.expect("Can Retrieve Seed");

		// This is done to give the keystore access to individual keys, this is necessary to avoid
		// redundant host functions for paired keys and re-use host functions implemented for each
		// element of the pair.
		self.generate_new::<ecdsa::Pair>(key_type, Some(&s))
			.expect("seed slice is valid");
		self.generate_new::<bls381::Pair>(key_type, Some(&s))
			.expect("seed slice is valid");

		Ok(pubkey)
	}

	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_sign(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa_bls381::Public,
		msg: &[u8],
	) -> Result<Option<ecdsa_bls381::Signature>, Error> {
		self.sign::<ecdsa_bls381::Pair>(key_type, public, msg)
	}

	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_sign_with_keccak256(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa_bls381::Public,
		msg: &[u8],
	) -> Result<Option<ecdsa_bls381::Signature>, Error> {
		let sig = self
			.pair::<ecdsa_bls381::Pair>(key_type, public)
			.map(|pair| pair.sign_with_hasher::<KeccakHasher>(msg));
		Ok(sig)
	}

	fn insert(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<(), ()> {
		self.keys
			.write()
			.entry(key_type)
			.or_default()
			.insert(public.to_owned(), suri.to_string());
		Ok(())
	}

	fn keys(&self, key_type: KeyTypeId) -> Result<Vec<Vec<u8>>, Error> {
		let keys = self
			.keys
			.read()
			.get(&key_type)
			.map(|map| map.keys().cloned().collect())
			.unwrap_or_default();
		Ok(keys)
	}

	fn has_keys(&self, public_keys: &[(Vec<u8>, KeyTypeId)]) -> bool {
		public_keys
			.iter()
			.all(|(k, t)| self.keys.read().get(t).and_then(|s| s.get(k)).is_some())
	}
}

impl Into<KeystorePtr> for MemoryKeystore {
	fn into(self) -> KeystorePtr {
		Arc::new(self)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use sp_core::{
		sr25519,
		testing::{ECDSA, ED25519, SR25519},
	};

	#[test]
	#[cfg(feature = "ml-dsa-44")]
	fn ml_dsa44_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.ml_dsa44_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, ml_dsa44::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.ml_dsa44_generate_new(ED25519, None).unwrap();
		assert_eq!(store.ml_dsa44_public_keys(ED25519).len(), 2);
		assert!(store.ml_dsa44_public_keys(ED25519).contains(&random));

		let sig = store.ml_dsa44_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa44::Pair::verify(&sig, b"msg", &public));
		assert!(store.ml_dsa44_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, ml_dsa44::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig = <ml_dsa44::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(ml_dsa44::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = ml_dsa44::CRYPTO_ID;
	}

	#[test]
	#[cfg(feature = "ml-dsa-65")]
	fn ml_dsa65_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.ml_dsa65_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, ml_dsa65::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.ml_dsa65_generate_new(ED25519, None).unwrap();
		assert_eq!(store.ml_dsa65_public_keys(ED25519).len(), 2);
		assert!(store.ml_dsa65_public_keys(ED25519).contains(&random));

		let sig = store.ml_dsa65_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa65::Pair::verify(&sig, b"msg", &public));
		assert!(store.ml_dsa65_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, ml_dsa65::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig = <ml_dsa65::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(ml_dsa65::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = ml_dsa65::CRYPTO_ID;
	}

	#[test]
	#[cfg(feature = "ml-dsa-87")]
	fn ml_dsa87_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.ml_dsa87_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, ml_dsa87::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.ml_dsa87_generate_new(ED25519, None).unwrap();
		assert_eq!(store.ml_dsa87_public_keys(ED25519).len(), 2);
		assert!(store.ml_dsa87_public_keys(ED25519).contains(&random));

		let sig = store.ml_dsa87_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa87::Pair::verify(&sig, b"msg", &public));
		assert!(store.ml_dsa87_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, ml_dsa87::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig = <ml_dsa87::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(ml_dsa87::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = ml_dsa87::CRYPTO_ID;
	}

	#[test]
	#[cfg(feature = "fn-dsa-512")]
	fn fn_dsa512_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.fn_dsa512_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, fn_dsa512::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.fn_dsa512_generate_new(ED25519, None).unwrap();
		assert_eq!(store.fn_dsa512_public_keys(ED25519).len(), 2);
		assert!(store.fn_dsa512_public_keys(ED25519).contains(&random));

		let sig = store.fn_dsa512_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(fn_dsa512::Pair::verify(&sig, b"msg", &public));
		assert!(store.fn_dsa512_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, fn_dsa512::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig = <fn_dsa512::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(fn_dsa512::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = fn_dsa512::CRYPTO_ID;
	}

	#[test]
	#[cfg(feature = "fn-dsa-1024")]
	fn fn_dsa1024_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.fn_dsa1024_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, fn_dsa1024::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.fn_dsa1024_generate_new(ED25519, None).unwrap();
		assert_eq!(store.fn_dsa1024_public_keys(ED25519).len(), 2);
		assert!(store.fn_dsa1024_public_keys(ED25519).contains(&random));

		let sig = store.fn_dsa1024_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(fn_dsa1024::Pair::verify(&sig, b"msg", &public));
		assert!(store.fn_dsa1024_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, fn_dsa1024::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig = <fn_dsa1024::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(fn_dsa1024::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = fn_dsa1024::CRYPTO_ID;
	}
	#[test]
	#[cfg(feature = "slh-dsa-sha2-128s")]
	fn slh_dsa_sha2_128s_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.slh_dsa_sha2_128s_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, slh_dsa_sha2_128s::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.slh_dsa_sha2_128s_generate_new(ED25519, None).unwrap();
		assert_eq!(store.slh_dsa_sha2_128s_public_keys(ED25519).len(), 2);
		assert!(store.slh_dsa_sha2_128s_public_keys(ED25519).contains(&random));

		let sig = store.slh_dsa_sha2_128s_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(slh_dsa_sha2_128s::Pair::verify(&sig, b"msg", &public));
		assert!(store.slh_dsa_sha2_128s_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, slh_dsa_sha2_128s::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig =
			<slh_dsa_sha2_128s::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(slh_dsa_sha2_128s::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = slh_dsa_sha2_128s::CRYPTO_ID;
	}
	#[test]
	#[cfg(feature = "slh-dsa-sha2-192s")]
	fn slh_dsa_sha2_192s_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.slh_dsa_sha2_192s_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, slh_dsa_sha2_192s::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.slh_dsa_sha2_192s_generate_new(ED25519, None).unwrap();
		assert_eq!(store.slh_dsa_sha2_192s_public_keys(ED25519).len(), 2);
		assert!(store.slh_dsa_sha2_192s_public_keys(ED25519).contains(&random));

		let sig = store.slh_dsa_sha2_192s_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(slh_dsa_sha2_192s::Pair::verify(&sig, b"msg", &public));
		assert!(store.slh_dsa_sha2_192s_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, slh_dsa_sha2_192s::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig =
			<slh_dsa_sha2_192s::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(slh_dsa_sha2_192s::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = slh_dsa_sha2_192s::CRYPTO_ID;
	}
	#[test]
	#[cfg(feature = "slh-dsa-sha2-256s")]
	fn slh_dsa_sha2_256s_generate_sign_verify() {
		use sp_core::crypto::{CryptoTypeId, Pair as _};
		let store = MemoryKeystore::new();
		let public = store.slh_dsa_sha2_256s_generate_new(ED25519, Some("//Alice")).unwrap();
		assert_eq!(public, slh_dsa_sha2_256s::Pair::from_string("//Alice", None).unwrap().public());
		let random = store.slh_dsa_sha2_256s_generate_new(ED25519, None).unwrap();
		assert_eq!(store.slh_dsa_sha2_256s_public_keys(ED25519).len(), 2);
		assert!(store.slh_dsa_sha2_256s_public_keys(ED25519).contains(&random));

		let sig = store.slh_dsa_sha2_256s_sign(ED25519, &public, b"msg").unwrap().unwrap();
		assert!(slh_dsa_sha2_256s::Pair::verify(&sig, b"msg", &public));
		assert!(store.slh_dsa_sha2_256s_sign(SR25519, &public, b"msg").unwrap().is_none());

		let encoded = store
			.sign_with(ED25519, slh_dsa_sha2_256s::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let sig =
			<slh_dsa_sha2_256s::Signature as codec::Decode>::decode(&mut &encoded[..]).unwrap();
		assert!(slh_dsa_sha2_256s::Pair::verify(&sig, b"msg", &public));
		let _: CryptoTypeId = slh_dsa_sha2_256s::CRYPTO_ID;
	}

	#[test]
	fn store_key_and_extract() {
		let store = MemoryKeystore::new();

		let public = store.ed25519_generate_new(ED25519, None).expect("Generates key");

		let public_keys = store.ed25519_public_keys(ED25519);

		assert!(public_keys.contains(&public.into()));
	}

	#[test]
	fn store_unknown_and_extract_it() {
		let store = MemoryKeystore::new();

		let secret_uri = "//Alice";
		let key_pair = sr25519::Pair::from_string(secret_uri, None).expect("Generates key pair");

		store
			.insert(SR25519, secret_uri, key_pair.public().as_ref())
			.expect("Inserts unknown key");

		let public_keys = store.sr25519_public_keys(SR25519);

		assert!(public_keys.contains(&key_pair.public().into()));
	}

	#[test]
	fn mismatched_secret_uri_signs_nothing() {
		let store = MemoryKeystore::new();
		let alice = sr25519::Pair::from_string("//Alice", None).unwrap();
		let bob = sr25519::Pair::from_string("//Bob", None).unwrap();

		// Alice's public key stored with Bob's secret URI.
		store.insert(SR25519, "//Bob", alice.public().as_ref()).unwrap();

		assert_eq!(store.sr25519_sign(SR25519, &alice.public(), b"msg").unwrap(), None);
		assert_eq!(
			store
				.sign_with(SR25519, sr25519::CRYPTO_ID, alice.public().as_slice(), b"msg")
				.unwrap(),
			None
		);
		let data = sr25519::vrf::VrfInput::new(b"Test", &[(b"one", &1_u64.to_le_bytes())])
			.into_sign_data();
		assert!(store.sr25519_vrf_sign(SR25519, &alice.public(), &data).unwrap().is_none());
		let input = sr25519::vrf::VrfInput::new(b"Test", &[(b"one", &1_u64.to_le_bytes())]);
		assert!(store
			.sr25519_vrf_pre_output(SR25519, &alice.public(), &input)
			.unwrap()
			.is_none());
		assert!(store.sr25519_public_keys(SR25519).is_empty());
		// Bob's key was never stored under his own public key.
		assert_eq!(store.sr25519_sign(SR25519, &bob.public(), b"msg").unwrap(), None);

		// Stored under the right public key, the same URI signs as before.
		store.insert(SR25519, "//Bob", bob.public().as_ref()).unwrap();
		let sig = store.sr25519_sign(SR25519, &bob.public(), b"msg").unwrap().unwrap();
		assert!(sr25519::Pair::verify(&sig, b"msg", &bob.public()));
		assert_eq!(store.sr25519_public_keys(SR25519), vec![bob.public()]);
	}

	#[test]
	fn unparseable_secret_uri_does_not_panic() {
		let store = MemoryKeystore::new();
		let sr = sr25519::Pair::from_string("//Alice", None).unwrap();
		let ed = ed25519::Pair::from_string("//Alice", None).unwrap();
		let ec = ecdsa::Pair::from_string("//Alice", None).unwrap();
		let bad = "not a valid secret uri";
		assert!(sr25519::Pair::from_string(bad, None).is_err());

		store.insert(SR25519, bad, sr.public().as_ref()).unwrap();
		store.insert(ED25519, bad, ed.public().as_ref()).unwrap();
		store.insert(ECDSA, bad, ec.public().as_ref()).unwrap();

		assert_eq!(store.sr25519_sign(SR25519, &sr.public(), b"msg").unwrap(), None);
		let data = sr25519::vrf::VrfInput::new(b"Test", &[(b"one", &1_u64.to_le_bytes())])
			.into_sign_data();
		assert!(store.sr25519_vrf_sign(SR25519, &sr.public(), &data).unwrap().is_none());
		let input = sr25519::vrf::VrfInput::new(b"Test", &[(b"one", &1_u64.to_le_bytes())]);
		assert!(store.sr25519_vrf_pre_output(SR25519, &sr.public(), &input).unwrap().is_none());
		assert_eq!(store.ed25519_sign(ED25519, &ed.public(), b"msg").unwrap(), None);
		assert_eq!(store.ecdsa_sign(ECDSA, &ec.public(), b"msg").unwrap(), None);
		assert_eq!(store.ecdsa_sign_prehashed(ECDSA, &ec.public(), &[0u8; 32]).unwrap(), None);
		assert_eq!(
			store
				.sign_with(ED25519, ed25519::CRYPTO_ID, ed.public().as_slice(), b"msg")
				.unwrap(),
			None
		);

		assert!(store.sr25519_public_keys(SR25519).is_empty());
		assert!(store.ed25519_public_keys(ED25519).is_empty());
		assert!(store.ecdsa_public_keys(ECDSA).is_empty());
	}

	#[test]
	fn sr25519_vrf_sign() {
		let store = MemoryKeystore::new();

		let secret_uri = "//Alice";
		let key_pair = sr25519::Pair::from_string(secret_uri, None).expect("Generates key pair");

		let data = sr25519::vrf::VrfInput::new(
			b"Test",
			&[
				(b"one", &1_u64.to_le_bytes()),
				(b"two", &2_u64.to_le_bytes()),
				(b"three", "test".as_bytes()),
			],
		)
		.into_sign_data();

		let result = store.sr25519_vrf_sign(SR25519, &key_pair.public(), &data);
		assert!(result.unwrap().is_none());

		store
			.insert(SR25519, secret_uri, key_pair.public().as_ref())
			.expect("Inserts unknown key");

		let result = store.sr25519_vrf_sign(SR25519, &key_pair.public(), &data);

		assert!(result.unwrap().is_some());
	}

	#[test]
	fn sr25519_vrf_pre_output() {
		let store = MemoryKeystore::new();

		let secret_uri = "//Alice";
		let pair = sr25519::Pair::from_string(secret_uri, None).expect("Generates key pair");

		let input = sr25519::vrf::VrfInput::new(
			b"Test",
			&[
				(b"one", &1_u64.to_le_bytes()),
				(b"two", &2_u64.to_le_bytes()),
				(b"three", "test".as_bytes()),
			],
		);

		let result = store.sr25519_vrf_pre_output(SR25519, &pair.public(), &input);
		assert!(result.unwrap().is_none());

		store
			.insert(SR25519, secret_uri, pair.public().as_ref())
			.expect("Inserts unknown key");

		let pre_output =
			store.sr25519_vrf_pre_output(SR25519, &pair.public(), &input).unwrap().unwrap();

		let result = pre_output.make_bytes::<32>(b"rand", &input, &pair.public());
		assert!(result.is_ok());
	}

	#[test]
	fn ecdsa_sign_prehashed_works() {
		let store = MemoryKeystore::new();

		let suri = "//Alice";
		let pair = ecdsa::Pair::from_string(suri, None).unwrap();

		// Let's pretend this to be the hash output as content doesn't really matter here.
		let hash = [0xff; 32];

		// no key in key store
		let res = store.ecdsa_sign_prehashed(ECDSA, &pair.public(), &hash).unwrap();
		assert!(res.is_none());

		// insert key, sign again
		store.insert(ECDSA, suri, pair.public().as_ref()).unwrap();

		let res = store.ecdsa_sign_prehashed(ECDSA, &pair.public(), &hash).unwrap();
		assert!(res.is_some());
	}

	#[test]
	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_sign_with_keccak_works() {
		use sp_core::testing::ECDSA_BLS377;

		let store = MemoryKeystore::new();

		let suri = "//Alice";
		let pair = ecdsa_bls381::Pair::from_string(suri, None).unwrap();

		let msg = b"this should be a normal unhashed message not a hash of a message because bls scheme comes with its own hashing";

		// insert key, sign again
		store.insert(ECDSA_BLS377, suri, pair.public().as_ref()).unwrap();

		let res = store
			.ecdsa_bls381_sign_with_keccak256(ECDSA_BLS377, &pair.public(), &msg[..])
			.unwrap();

		assert!(res.is_some());

		// does not verify with default out-of-the-box verification
		assert!(!ecdsa_bls381::Pair::verify(&res.unwrap(), &msg[..], &pair.public()));

		// should verify using keccak256 as hasher
		assert!(ecdsa_bls381::Pair::verify_with_hasher::<KeccakHasher>(
			&res.unwrap(),
			msg,
			&pair.public()
		));
	}

	#[test]
	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_generate_with_none_works() {
		use sp_core::testing::ECDSA_BLS381;

		let store = MemoryKeystore::new();
		let ecdsa_bls381_key =
			store.ecdsa_bls381_generate_new(ECDSA_BLS381, None).expect("Can generate key..");

		let ecdsa_keys = store.ecdsa_public_keys(ECDSA_BLS381);
		let bls381_keys = store.bls381_public_keys(ECDSA_BLS381);
		let ecdsa_bls381_keys = store.ecdsa_bls381_public_keys(ECDSA_BLS381);

		assert_eq!(ecdsa_keys.len(), 1);
		assert_eq!(bls381_keys.len(), 1);
		assert_eq!(ecdsa_bls381_keys.len(), 1);

		let ecdsa_key = ecdsa_keys[0];
		let bls381_key = bls381_keys[0];

		let mut combined_key_raw = [0u8; ecdsa_bls381::PUBLIC_KEY_LEN];
		combined_key_raw[..ecdsa::PUBLIC_KEY_SERIALIZED_SIZE].copy_from_slice(ecdsa_key.as_ref());
		combined_key_raw[ecdsa::PUBLIC_KEY_SERIALIZED_SIZE..].copy_from_slice(bls381_key.as_ref());
		let combined_key = ecdsa_bls381::Public::from_raw(combined_key_raw);

		assert_eq!(combined_key, ecdsa_bls381_key);
	}

	#[test]
	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_generate_with_seed_works() {
		use sp_core::testing::ECDSA_BLS381;

		let store = MemoryKeystore::new();
		let ecdsa_bls381_key = store
			.ecdsa_bls381_generate_new(ECDSA_BLS381, Some("//Alice"))
			.expect("Can generate key..");

		let ecdsa_keys = store.ecdsa_public_keys(ECDSA_BLS381);
		let bls381_keys = store.bls381_public_keys(ECDSA_BLS381);
		let ecdsa_bls381_keys = store.ecdsa_bls381_public_keys(ECDSA_BLS381);

		assert_eq!(ecdsa_keys.len(), 1);
		assert_eq!(bls381_keys.len(), 1);
		assert_eq!(ecdsa_bls381_keys.len(), 1);

		let ecdsa_key = ecdsa_keys[0];
		let bls381_key = bls381_keys[0];

		let mut combined_key_raw = [0u8; ecdsa_bls381::PUBLIC_KEY_LEN];
		combined_key_raw[..ecdsa::PUBLIC_KEY_SERIALIZED_SIZE].copy_from_slice(ecdsa_key.as_ref());
		combined_key_raw[ecdsa::PUBLIC_KEY_SERIALIZED_SIZE..].copy_from_slice(bls381_key.as_ref());
		let combined_key = ecdsa_bls381::Public::from_raw(combined_key_raw);

		assert_eq!(combined_key, ecdsa_bls381_key);
	}

	#[test]
	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_vrf_sign() {
		use sp_core::testing::BANDERSNATCH;

		let store = MemoryKeystore::new();

		let secret_uri = "//Alice";
		let key_pair =
			bandersnatch::Pair::from_string(secret_uri, None).expect("Generates key pair");
		let sign_data = bandersnatch::vrf::VrfSignData::new(b"vrf_input", b"aux_data");

		let result = store.bandersnatch_vrf_sign(BANDERSNATCH, &key_pair.public(), &sign_data);
		assert!(result.unwrap().is_none());

		store
			.insert(BANDERSNATCH, secret_uri, key_pair.public().as_ref())
			.expect("Inserts unknown key");

		let result = store.bandersnatch_vrf_sign(BANDERSNATCH, &key_pair.public(), &sign_data);

		assert!(result.unwrap().is_some());
	}

	#[test]
	#[cfg(feature = "bandersnatch-experimental")]
	fn bandersnatch_ring_vrf_sign() {
		use sp_core::testing::BANDERSNATCH;

		let store = MemoryKeystore::new();

		let ring_ctx = bandersnatch::ring_vrf::RingContext::<1024>::new_testing();

		let mut pks: Vec<_> = (0..16)
			.map(|i| bandersnatch::Pair::from_seed(&[i as u8; 32]).public())
			.collect();

		let prover_idx = 3;
		let prover = ring_ctx.prover(&pks, prover_idx);

		let secret_uri = "//Alice";
		let pair = bandersnatch::Pair::from_string(secret_uri, None).expect("Generates key pair");
		pks[prover_idx] = pair.public();

		let sign_data = bandersnatch::vrf::VrfSignData::new(b"vrf_input", b"aux_data");

		let result =
			store.bandersnatch_ring_vrf_sign(BANDERSNATCH, &pair.public(), &sign_data, &prover);
		assert!(result.unwrap().is_none());

		store
			.insert(BANDERSNATCH, secret_uri, pair.public().as_ref())
			.expect("Inserts unknown key");

		let result =
			store.bandersnatch_ring_vrf_sign(BANDERSNATCH, &pair.public(), &sign_data, &prover);

		assert!(result.unwrap().is_some());
	}
}
