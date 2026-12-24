// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
//! Local keystore implementation

use parking_lot::RwLock;
use sp_application_crypto::{AppCrypto, AppPair, IsWrappedBy};
use sp_core::{
	crypto::{ByteArray, ExposeSecret, KeyTypeId, Pair as CorePair, SecretString, VrfSecret},
	ecdsa, ed25519, sr25519,
};
use sp_keystore::{Error as TraitError, Keystore, KeystorePtr};
use std::{
	any::{Any, TypeId},
	collections::HashMap,
	fs::{self, File},
	io::Write,
	path::PathBuf,
	sync::Arc,
};

sp_keystore::bandersnatch_experimental_enabled! {
use sp_core::bandersnatch;
}

sp_keystore::bls_experimental_enabled! {
use sp_core::{bls381, ecdsa_bls381, KeccakHasher, proof_of_possession::ProofOfPossessionGenerator};
}

sp_keystore::ml_dsa44_enabled! {
use sp_core::ml_dsa44;
}

sp_keystore::ml_dsa65_enabled! {
use sp_core::ml_dsa65;
}

sp_keystore::ml_dsa87_enabled! {
use sp_core::ml_dsa87;
}

sp_keystore::fn_dsa512_enabled! {
use sp_core::fn_dsa512;
}

sp_keystore::fn_dsa1024_enabled! {
use sp_core::fn_dsa1024;
}

sp_keystore::ed25519_ml_dsa65_enabled! {
use sp_core::hybrid::ed25519_ml_dsa65;
}

sp_keystore::ed25519_fn_dsa512_enabled! {
use sp_core::hybrid::ed25519_fn_dsa512;
}

use crate::{Error, Result};

/// The usual file-name length limit (ext4, XFS, Btrfs, APFS, NTFS).
const MAX_FILE_NAME_LEN: usize = 255;

/// The suffix of a key file named after a hash of its public key (see
/// [`KeystoreInner::key_file_path`]).
const HASHED_SUFFIX: &str = ".hashed";

/// A local based keystore that is either memory-based or filesystem-based.
pub struct LocalKeystore(RwLock<KeystoreInner>);

impl LocalKeystore {
	/// Create a local keystore from filesystem.
	///
	/// The keystore will be created at `path`. The keystore optionally supports to encrypt/decrypt
	/// the keys in the keystore using `password`.
	///
	/// NOTE: Even when passing a `password`, the keys on disk appear to look like normal secret
	/// uris. However, without having the correct password the secret uri will not generate the
	/// correct private key. See [`SecretUri`](sp_core::crypto::SecretUri) for more information.
	pub fn open<T: Into<PathBuf>>(path: T, password: Option<SecretString>) -> Result<Self> {
		let inner = KeystoreInner::open(path, password)?;
		Ok(Self(RwLock::new(inner)))
	}

	/// Create a local keystore in memory.
	pub fn in_memory() -> Self {
		let inner = KeystoreInner::new_in_memory();
		Self(RwLock::new(inner))
	}

	/// Get a key pair for the given public key.
	///
	/// Returns `Ok(None)` if the key doesn't exist, `Ok(Some(_))` if the key exists and
	/// `Err(_)` when something failed.
	pub fn key_pair<Pair: AppPair>(
		&self,
		public: &<Pair as AppCrypto>::Public,
	) -> Result<Option<Pair>>
	where
		Pair::Generic: Clone + Send + Sync + 'static,
	{
		self.0.read().key_pair::<Pair>(public)
	}

	fn public_keys<T: CorePair>(&self, key_type: KeyTypeId) -> Vec<T::Public> {
		self.0
			.read()
			.raw_public_keys(key_type)
			.map(|v| {
				v.into_iter().filter_map(|k| T::Public::from_slice(k.as_slice()).ok()).collect()
			})
			.unwrap_or_default()
	}

	fn generate_new<T: CorePair + Clone + Send + Sync + 'static>(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> std::result::Result<T::Public, TraitError> {
		let pair = match seed {
			Some(seed) => self.0.write().insert_ephemeral_from_seed_by_type::<T>(seed, key_type),
			None => self.0.write().generate_by_type::<T>(key_type),
		}
		.map_err(|e| -> TraitError { e.into() })?;
		Ok(pair.public())
	}

	fn sign<T: CorePair + Clone + Send + Sync + 'static>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		msg: &[u8],
	) -> std::result::Result<Option<T::Signature>, TraitError> {
		let signature = self
			.0
			.read()
			.key_pair_by_type::<T>(public, key_type)?
			.map(|pair| pair.sign(msg));
		Ok(signature)
	}

	fn vrf_sign<T: CorePair + VrfSecret + Clone + Send + Sync + 'static>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		data: &T::VrfSignData,
	) -> std::result::Result<Option<T::VrfSignature>, TraitError> {
		let sig = self
			.0
			.read()
			.key_pair_by_type::<T>(public, key_type)?
			.map(|pair| pair.vrf_sign(data));
		Ok(sig)
	}

	fn vrf_pre_output<T: CorePair + VrfSecret + Clone + Send + Sync + 'static>(
		&self,
		key_type: KeyTypeId,
		public: &T::Public,
		input: &T::VrfInput,
	) -> std::result::Result<Option<T::VrfPreOutput>, TraitError> {
		let pre_output = self
			.0
			.read()
			.key_pair_by_type::<T>(public, key_type)?
			.map(|pair| pair.vrf_pre_output(input));
		Ok(pre_output)
	}

	sp_keystore::bls_experimental_enabled! {
		fn generate_proof_of_possession<
			T: CorePair + ProofOfPossessionGenerator + Clone + Send + Sync + 'static,
		>(
			&self,
			key_type: KeyTypeId,
			public: &T::Public,
			owner: &[u8],
		) -> std::result::Result<Option<T::ProofOfPossession>, TraitError> {
			let proof_of_possession = self
				.0
				.read()
				.key_pair_by_type::<T>(public, key_type)?
				.map(|mut pair| pair.generate_proof_of_possession(owner));
			Ok(proof_of_possession)
		}
	}
}

impl Keystore for LocalKeystore {
	/// Insert a new secret key.
	///
	/// WARNING: if the secret keypair has been manually generated using a password
	/// (e.g. using methods such as [`sp_core::crypto::Pair::from_phrase`]) then such
	/// a password must match the one used to open the keystore via [`LocalKeystore::open`].
	/// If the passwords doesn't match then the inserted key ends up being unusable under
	/// the current keystore instance.
	fn insert(
		&self,
		key_type: KeyTypeId,
		suri: &str,
		public: &[u8],
	) -> std::result::Result<(), ()> {
		self.0.write().insert(key_type, suri, public).map_err(|_| ())
	}

	fn keys(&self, key_type: KeyTypeId) -> std::result::Result<Vec<Vec<u8>>, TraitError> {
		self.0.read().raw_public_keys(key_type).map_err(|e| e.into())
	}

	fn has_keys(&self, public_keys: &[(Vec<u8>, KeyTypeId)]) -> bool {
		public_keys
			.iter()
			.all(|(p, t)| self.0.read().key_phrase_by_type(p, *t).ok().flatten().is_some())
	}

	fn sr25519_public_keys(&self, key_type: KeyTypeId) -> Vec<sr25519::Public> {
		self.public_keys::<sr25519::Pair>(key_type)
	}

	/// Generate a new pair compatible with the 'ed25519' signature scheme.
	///
	/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
	fn sr25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> std::result::Result<sr25519::Public, TraitError> {
		self.generate_new::<sr25519::Pair>(key_type, seed)
	}

	fn sr25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		msg: &[u8],
	) -> std::result::Result<Option<sr25519::Signature>, TraitError> {
		self.sign::<sr25519::Pair>(key_type, public, msg)
	}

	fn sr25519_vrf_sign(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		data: &sr25519::vrf::VrfSignData,
	) -> std::result::Result<Option<sr25519::vrf::VrfSignature>, TraitError> {
		self.vrf_sign::<sr25519::Pair>(key_type, public, data)
	}

	fn sr25519_vrf_pre_output(
		&self,
		key_type: KeyTypeId,
		public: &sr25519::Public,
		input: &sr25519::vrf::VrfInput,
	) -> std::result::Result<Option<sr25519::vrf::VrfPreOutput>, TraitError> {
		self.vrf_pre_output::<sr25519::Pair>(key_type, public, input)
	}

	fn ed25519_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519::Public> {
		self.public_keys::<ed25519::Pair>(key_type)
	}

	/// Generate a new pair compatible with the 'sr25519' signature scheme.
	///
	/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
	fn ed25519_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> std::result::Result<ed25519::Public, TraitError> {
		self.generate_new::<ed25519::Pair>(key_type, seed)
	}

	fn ed25519_sign(
		&self,
		key_type: KeyTypeId,
		public: &ed25519::Public,
		msg: &[u8],
	) -> std::result::Result<Option<ed25519::Signature>, TraitError> {
		self.sign::<ed25519::Pair>(key_type, public, msg)
	}

	fn ecdsa_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa::Public> {
		self.public_keys::<ecdsa::Pair>(key_type)
	}

	/// Generate a new pair compatible with the 'ecdsa' signature scheme.
	///
	/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
	fn ecdsa_generate_new(
		&self,
		key_type: KeyTypeId,
		seed: Option<&str>,
	) -> std::result::Result<ecdsa::Public, TraitError> {
		self.generate_new::<ecdsa::Pair>(key_type, seed)
	}

	fn ecdsa_sign(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8],
	) -> std::result::Result<Option<ecdsa::Signature>, TraitError> {
		self.sign::<ecdsa::Pair>(key_type, public, msg)
	}

	fn ecdsa_sign_prehashed(
		&self,
		key_type: KeyTypeId,
		public: &ecdsa::Public,
		msg: &[u8; 32],
	) -> std::result::Result<Option<ecdsa::Signature>, TraitError> {
		let sig = self
			.0
			.read()
			.key_pair_by_type::<ecdsa::Pair>(public, key_type)?
			.map(|pair| pair.sign_prehashed(msg));
		Ok(sig)
	}

	sp_keystore::bandersnatch_experimental_enabled! {
		fn bandersnatch_public_keys(&self, key_type: KeyTypeId) -> Vec<bandersnatch::Public> {
			self.public_keys::<bandersnatch::Pair>(key_type)
		}

		/// Generate a new pair compatible with the 'bandersnatch' signature scheme.
		///
		/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
		fn bandersnatch_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<bandersnatch::Public, TraitError> {
			self.generate_new::<bandersnatch::Pair>(key_type, seed)
		}

		fn bandersnatch_sign(
			&self,
			key_type: KeyTypeId,
			public: &bandersnatch::Public,
			msg: &[u8],
		) -> std::result::Result<Option<bandersnatch::Signature>, TraitError> {
			self.sign::<bandersnatch::Pair>(key_type, public, msg)
		}

		fn bandersnatch_vrf_sign(
			&self,
			key_type: KeyTypeId,
			public: &bandersnatch::Public,
			data: &bandersnatch::vrf::VrfSignData,
		) -> std::result::Result<Option<bandersnatch::vrf::VrfSignature>, TraitError> {
			self.vrf_sign::<bandersnatch::Pair>(key_type, public, data)
		}

		fn bandersnatch_vrf_pre_output(
			&self,
			key_type: KeyTypeId,
			public: &bandersnatch::Public,
			input: &bandersnatch::vrf::VrfInput,
		) -> std::result::Result<Option<bandersnatch::vrf::VrfPreOutput>, TraitError> {
			self.vrf_pre_output::<bandersnatch::Pair>(key_type, public, input)
		}

		fn bandersnatch_ring_vrf_sign(
			&self,
			key_type: KeyTypeId,
			public: &bandersnatch::Public,
			data: &bandersnatch::vrf::VrfSignData,
			prover: &bandersnatch::ring_vrf::RingProver,
		) -> std::result::Result<Option<bandersnatch::ring_vrf::RingVrfSignature>, TraitError> {
			let sig = self
				.0
				.read()
				.key_pair_by_type::<bandersnatch::Pair>(public, key_type)?
				.map(|pair| pair.ring_vrf_sign(data, prover));
			Ok(sig)
		}
	}

	sp_keystore::ml_dsa44_enabled! {
		fn ml_dsa44_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa44::Public> {
			self.public_keys::<ml_dsa44::Pair>(key_type)
		}

		/// Generate a new `ML-DSA-44` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn ml_dsa44_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ml_dsa44::Public, TraitError> {
			self.generate_new::<ml_dsa44::Pair>(key_type, seed)
		}

		fn ml_dsa44_sign(
			&self,
			key_type: KeyTypeId,
			public: &ml_dsa44::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ml_dsa44::Signature>, TraitError> {
			self.sign::<ml_dsa44::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::ml_dsa65_enabled! {
		fn ml_dsa65_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa65::Public> {
			self.public_keys::<ml_dsa65::Pair>(key_type)
		}

		/// Generate a new `ML-DSA-65` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn ml_dsa65_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ml_dsa65::Public, TraitError> {
			self.generate_new::<ml_dsa65::Pair>(key_type, seed)
		}

		fn ml_dsa65_sign(
			&self,
			key_type: KeyTypeId,
			public: &ml_dsa65::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ml_dsa65::Signature>, TraitError> {
			self.sign::<ml_dsa65::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::ml_dsa87_enabled! {
		fn ml_dsa87_public_keys(&self, key_type: KeyTypeId) -> Vec<ml_dsa87::Public> {
			self.public_keys::<ml_dsa87::Pair>(key_type)
		}

		/// Generate a new `ML-DSA-87` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn ml_dsa87_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ml_dsa87::Public, TraitError> {
			self.generate_new::<ml_dsa87::Pair>(key_type, seed)
		}

		fn ml_dsa87_sign(
			&self,
			key_type: KeyTypeId,
			public: &ml_dsa87::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ml_dsa87::Signature>, TraitError> {
			self.sign::<ml_dsa87::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::fn_dsa512_enabled! {
		fn fn_dsa512_public_keys(&self, key_type: KeyTypeId) -> Vec<fn_dsa512::Public> {
			self.public_keys::<fn_dsa512::Pair>(key_type)
		}

		/// Generate a new `FN-DSA-512` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn fn_dsa512_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<fn_dsa512::Public, TraitError> {
			self.generate_new::<fn_dsa512::Pair>(key_type, seed)
		}

		fn fn_dsa512_sign(
			&self,
			key_type: KeyTypeId,
			public: &fn_dsa512::Public,
			msg: &[u8],
		) -> std::result::Result<Option<fn_dsa512::Signature>, TraitError> {
			self.sign::<fn_dsa512::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::fn_dsa1024_enabled! {
		fn fn_dsa1024_public_keys(&self, key_type: KeyTypeId) -> Vec<fn_dsa1024::Public> {
			self.public_keys::<fn_dsa1024::Pair>(key_type)
		}

		/// Generate a new `FN-DSA-1024` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn fn_dsa1024_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<fn_dsa1024::Public, TraitError> {
			self.generate_new::<fn_dsa1024::Pair>(key_type, seed)
		}

		fn fn_dsa1024_sign(
			&self,
			key_type: KeyTypeId,
			public: &fn_dsa1024::Public,
			msg: &[u8],
		) -> std::result::Result<Option<fn_dsa1024::Signature>, TraitError> {
			self.sign::<fn_dsa1024::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::ed25519_ml_dsa65_enabled! {
		fn ed25519_ml_dsa65_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519_ml_dsa65::Public> {
			self.public_keys::<ed25519_ml_dsa65::Pair>(key_type)
		}

		/// Generate a new `Ed25519MlDsa65` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn ed25519_ml_dsa65_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ed25519_ml_dsa65::Public, TraitError> {
			self.generate_new::<ed25519_ml_dsa65::Pair>(key_type, seed)
		}

		fn ed25519_ml_dsa65_sign(
			&self,
			key_type: KeyTypeId,
			public: &ed25519_ml_dsa65::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ed25519_ml_dsa65::Signature>, TraitError> {
			self.sign::<ed25519_ml_dsa65::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::ed25519_fn_dsa512_enabled! {
		fn ed25519_fn_dsa512_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519_fn_dsa512::Public> {
			self.public_keys::<ed25519_fn_dsa512::Pair>(key_type)
		}

		/// Generate a new `Ed25519FnDsa512` key pair.
		///
		/// If `seed` is `Some`, the key is ephemeral and kept in memory. On disk, the key file is
		/// named after a hash of the public key (see [`KeystoreInner::key_file_path`]).
		fn ed25519_fn_dsa512_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ed25519_fn_dsa512::Public, TraitError> {
			self.generate_new::<ed25519_fn_dsa512::Pair>(key_type, seed)
		}

		fn ed25519_fn_dsa512_sign(
			&self,
			key_type: KeyTypeId,
			public: &ed25519_fn_dsa512::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ed25519_fn_dsa512::Signature>, TraitError> {
			self.sign::<ed25519_fn_dsa512::Pair>(key_type, public, msg)
		}
	}

	sp_keystore::bls_experimental_enabled! {
		fn bls381_public_keys(&self, key_type: KeyTypeId) -> Vec<bls381::Public> {
			self.public_keys::<bls381::Pair>(key_type)
		}

		/// Generate a new pair compatible with the 'bls381' signature scheme.
		///
		/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
		fn bls381_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<bls381::Public, TraitError> {
			self.generate_new::<bls381::Pair>(key_type, seed)
		}

		fn bls381_sign(
			&self,
			key_type: KeyTypeId,
			public: &bls381::Public,
			msg: &[u8],
		) -> std::result::Result<Option<bls381::Signature>, TraitError> {
			self.sign::<bls381::Pair>(key_type, public, msg)
		}

		fn bls381_generate_proof_of_possession(
			&self,
			key_type: KeyTypeId,
			public: &bls381::Public,
			owner: &[u8],
		) -> std::result::Result<Option<bls381::ProofOfPossession>, TraitError> {
			self.generate_proof_of_possession::<bls381::Pair>(key_type, public, owner)
		}

		fn ecdsa_bls381_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa_bls381::Public> {
			self.public_keys::<ecdsa_bls381::Pair>(key_type)
		}

		/// Generate a new pair of paired-keys compatible with the '(ecdsa,bls381)' signature scheme.
		///
		/// If `[seed]` is `Some` then the key will be ephemeral and stored in memory.
		fn ecdsa_bls381_generate_new(
			&self,
			key_type: KeyTypeId,
			seed: Option<&str>,
		) -> std::result::Result<ecdsa_bls381::Public, TraitError> {
			let pubkey = self.generate_new::<ecdsa_bls381::Pair>(key_type, seed)?;

			let s = self
				.0
				.read()
				.additional
				.get(&(key_type, pubkey.to_vec()))
				.map(|s| s.to_string())
				.expect("Can retrieve seed");

			// This is done to give the keystore access to individual keys, this is necessary to avoid
			// unnecessary host functions for paired keys and re-use host functions implemented for each
			// element of the pair.
			self.generate_new::<ecdsa::Pair>(key_type, Some(&*s)).expect("seed slice is valid");
			self.generate_new::<bls381::Pair>(key_type, Some(&*s)).expect("seed slice is valid");

			Ok(pubkey)
		}

		fn ecdsa_bls381_sign(
			&self,
			key_type: KeyTypeId,
			public: &ecdsa_bls381::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ecdsa_bls381::Signature>, TraitError> {
			self.sign::<ecdsa_bls381::Pair>(key_type, public, msg)
		}

		fn ecdsa_bls381_sign_with_keccak256(
			&self,
			key_type: KeyTypeId,
			public: &ecdsa_bls381::Public,
			msg: &[u8],
		) -> std::result::Result<Option<ecdsa_bls381::Signature>, TraitError> {
			 let sig = self.0
			.read()
			.key_pair_by_type::<ecdsa_bls381::Pair>(public, key_type)?
			.map(|pair| pair.sign_with_hasher::<KeccakHasher>(msg));
			Ok(sig)
		}
	}
}

impl Into<KeystorePtr> for LocalKeystore {
	fn into(self) -> KeystorePtr {
		Arc::new(self)
	}
}

/// Cache key of a derived pair. Key type, pair type, raw public key and `blake2_256` of the phrase.
type PairCacheKey = (KeyTypeId, TypeId, Vec<u8>, [u8; 32]);

/// A local key store.
///
/// Stores key pairs in a file system store + short lived key pairs in memory.
///
/// Every pair that is being generated by a `seed`, will be placed in memory.
struct KeystoreInner {
	path: Option<PathBuf>,
	/// Map over `(KeyTypeId, Raw public key)` -> `Key phrase/seed`
	additional: HashMap<(KeyTypeId, Vec<u8>), String>,
	password: Option<SecretString>,
	/// Pairs derived from their phrase, by [`PairCacheKey`], kept for the lifetime of this store.
	pairs: RwLock<HashMap<PairCacheKey, Box<dyn Any + Send + Sync>>>,
}

impl KeystoreInner {
	/// Open the store at the given path.
	///
	/// Optionally takes a password that will be used to encrypt/decrypt the keys.
	fn open<T: Into<PathBuf>>(path: T, password: Option<SecretString>) -> Result<Self> {
		let path = path.into();
		fs::create_dir_all(&path)?;

		Ok(Self {
			path: Some(path),
			additional: HashMap::new(),
			password,
			pairs: RwLock::new(HashMap::new()),
		})
	}

	/// Get the password for this store.
	fn password(&self) -> Option<&str> {
		self.password.as_ref().map(|p| p.expose_secret()).map(|p| p.as_str())
	}

	/// Create a new in-memory store.
	fn new_in_memory() -> Self {
		Self {
			path: None,
			additional: HashMap::new(),
			password: None,
			pairs: RwLock::new(HashMap::new()),
		}
	}

	fn pair_cache_key<Pair: CorePair + 'static>(
		key_type: KeyTypeId,
		public: &[u8],
		phrase: &str,
	) -> PairCacheKey {
		(
			key_type,
			TypeId::of::<Pair>(),
			public.to_vec(),
			sp_core::hashing::blake2_256(phrase.as_bytes()),
		)
	}

	fn cached_pair<Pair: CorePair + Clone + Send + Sync + 'static>(
		&self,
		key: &PairCacheKey,
	) -> Option<Pair> {
		self.pairs.read().get(key).and_then(|pair| pair.downcast_ref::<Pair>().cloned())
	}

	fn cache_pair<Pair: CorePair + Clone + Send + Sync + 'static>(
		&self,
		key: PairCacheKey,
		pair: &Pair,
	) {
		self.pairs.write().insert(key, Box::new(pair.clone()));
	}

	/// Get the key phrase for the given public key and key type from the in-memory store.
	fn get_additional_pair(&self, public: &[u8], key_type: KeyTypeId) -> Option<&String> {
		let key = (key_type, public.to_vec());
		self.additional.get(&key)
	}

	/// Insert the given public/private key pair with the given key type.
	///
	/// Does not place it into the file system store.
	fn insert_ephemeral_pair<Pair: CorePair + Clone + Send + Sync + 'static>(
		&mut self,
		pair: &Pair,
		seed: &str,
		key_type: KeyTypeId,
	) {
		let key = (key_type, pair.public().to_raw_vec());
		self.additional.insert(key, seed.into());
		let cache_key = Self::pair_cache_key::<Pair>(key_type, pair.public().as_slice(), seed);
		self.cache_pair(cache_key, pair);
	}

	/// Insert a new key with anonymous crypto.
	///
	/// Places it into the file system store, if a path is configured.
	fn insert(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<()> {
		if let Some(path) = self.key_file_path(public, key_type) {
			Self::write_key_file(path, suri, public)?;
		}

		Ok(())
	}

	/// Generate a new key.
	///
	/// Places it into the file system store, if a path is configured. Otherwise insert
	/// it into the memory cache only.
	fn generate_by_type<Pair: CorePair + Clone + Send + Sync + 'static>(
		&mut self,
		key_type: KeyTypeId,
	) -> Result<Pair> {
		let (pair, phrase, _) = Pair::generate_with_phrase(self.password());
		if let Some(path) = self.key_file_path(pair.public().as_slice(), key_type) {
			Self::write_key_file(path, &phrase, pair.public().as_slice())?;
		} else {
			self.insert_ephemeral_pair(&pair, &phrase, key_type);
		}
		let cache_key = Self::pair_cache_key::<Pair>(key_type, pair.public().as_slice(), &phrase);
		self.cache_pair(cache_key, &pair);

		Ok(pair)
	}

	/// Write the key file `file` for `public`: the JSON string `suri`, or for a file named after
	/// a hash of the key, the JSON object `{"suri": suri, "public": "<hex public key>"}`.
	fn write_key_file(file: PathBuf, suri: &str, public: &[u8]) -> Result<()> {
		if Self::is_hashed_key_file(&file) {
			let data = serde_json::json!({
				"suri": suri,
				"public": array_bytes::bytes2hex("", public),
			});
			return Self::write_to_file(file, &data);
		}
		Self::write_to_file(file, &serde_json::Value::from(suri))
	}

	/// Is `file` named after a hash of its public key?
	fn is_hashed_key_file(file: &std::path::Path) -> bool {
		file.file_name()
			.and_then(|n| n.to_str())
			.map_or(false, |n| n.ends_with(HASHED_SUFFIX))
	}

	/// Read a key file named after a hash of its public key: `(suri, public key)`.
	fn read_hashed_key_file(file: &std::path::Path) -> Result<(String, Vec<u8>)> {
		let content: serde_json::Value = serde_json::from_reader(&File::open(file)?)?;
		let field = |name: &str| content.get(name).and_then(|v| v.as_str());
		let (Some(suri), Some(public)) = (field("suri"), field("public")) else {
			return Err(Error::InvalidPhrase);
		};
		let public = array_bytes::hex2bytes(public).map_err(|_| Error::InvalidPhrase)?;
		Ok((suri.into(), public))
	}

	/// Write the given `data` to `file`.
	fn write_to_file(file: PathBuf, data: &serde_json::Value) -> Result<()> {
		let mut file = File::create(file)?;

		#[cfg(target_family = "unix")]
		{
			use std::os::unix::fs::PermissionsExt;
			file.set_permissions(fs::Permissions::from_mode(0o600))?;
		}

		serde_json::to_writer(&file, data)?;
		file.flush()?;
		Ok(())
	}

	/// Create a new key from seed.
	///
	/// Does not place it into the file system store.
	fn insert_ephemeral_from_seed_by_type<Pair: CorePair + Clone + Send + Sync + 'static>(
		&mut self,
		seed: &str,
		key_type: KeyTypeId,
	) -> Result<Pair> {
		let pair = Pair::from_string(seed, None).map_err(|_| Error::InvalidSeed)?;
		self.insert_ephemeral_pair(&pair, seed, key_type);
		Ok(pair)
	}

	/// Get the key phrase for a given public key and key type.
	fn key_phrase_by_type(&self, public: &[u8], key_type: KeyTypeId) -> Result<Option<String>> {
		if let Some(phrase) = self.get_additional_pair(public, key_type) {
			return Ok(Some(phrase.clone()));
		}

		let path = if let Some(path) = self.key_file_path(public, key_type) {
			path
		} else {
			return Ok(None);
		};

		if !path.exists() {
			Ok(None)
		} else if Self::is_hashed_key_file(&path) {
			let (suri, stored) = Self::read_hashed_key_file(&path)?;
			Ok((stored == public).then_some(suri))
		} else {
			let file = File::open(path)?;

			serde_json::from_reader(&file).map_err(Into::into).map(Some)
		}
	}

	/// Get a key pair for the given public key and key type.
	fn key_pair_by_type<Pair: CorePair + Clone + Send + Sync + 'static>(
		&self,
		public: &Pair::Public,
		key_type: KeyTypeId,
	) -> Result<Option<Pair>> {
		let phrase = if let Some(p) = self.key_phrase_by_type(public.as_slice(), key_type)? {
			p
		} else {
			return Ok(None);
		};

		let cache_key = Self::pair_cache_key::<Pair>(key_type, public.as_slice(), &phrase);
		if let Some(pair) = self.cached_pair::<Pair>(&cache_key) {
			return Ok(Some(pair));
		}

		let pair = Pair::from_string(&phrase, self.password()).map_err(|_| Error::InvalidPhrase)?;

		if &pair.public() == public {
			self.cache_pair(cache_key, &pair);
			Ok(Some(pair))
		} else {
			Err(Error::PublicKeyMismatch)
		}
	}

	/// Get the file path for the given public key and key type.
	///
	/// Returns `None` if the keystore only exists in-memory and there isn't any path to provide.
	///
	/// The file name is the hex key type followed by the hex public key, and the file holds the
	/// JSON string of the key's SURI. A public key too long for that to fit in a file name (the
	/// post-quantum keys, up to 2592 bytes) is named after its hash instead: the hex key type, the
	/// hex `blake2_256` of the public key and [`HASHED_SUFFIX`]; that file holds the JSON object
	/// `{"suri": ..., "public": "<hex public key>"}`. Older versions skip such files, since their
	/// names aren't hex.
	fn key_file_path(&self, public: &[u8], key_type: KeyTypeId) -> Option<PathBuf> {
		let mut buf = self.path.as_ref()?.clone();
		let key_type = array_bytes::bytes2hex("", &key_type.0);
		if key_type.len() + 2 * public.len() <= MAX_FILE_NAME_LEN {
			let key = array_bytes::bytes2hex("", public);
			buf.push(key_type + key.as_str());
		} else {
			let hash = array_bytes::bytes2hex("", sp_core::hashing::blake2_256(public));
			buf.push(key_type + hash.as_str() + HASHED_SUFFIX);
		}
		Some(buf)
	}

	/// Returns a list of raw public keys filtered by `KeyTypeId`
	fn raw_public_keys(&self, key_type: KeyTypeId) -> Result<Vec<Vec<u8>>> {
		let mut public_keys: Vec<Vec<u8>> = self
			.additional
			.keys()
			.into_iter()
			.filter_map(|k| if k.0 == key_type { Some(k.1.clone()) } else { None })
			.collect();

		if let Some(path) = &self.path {
			for entry in fs::read_dir(&path)? {
				let entry = entry?;
				let path = entry.path();

				// skip directories and non-unicode file names (hex is unicode)
				if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
					if let Some(stem) = name.strip_suffix(HASHED_SUFFIX) {
						// A key named after its hash: the public key is in the file.
						match array_bytes::hex2bytes(stem) {
							Ok(ref hex) if hex.len() == 4 + 32 && hex[0..4] == key_type.0 => {
								let (_, public) = Self::read_hashed_key_file(&path)?;
								public_keys.push(public);
							},
							_ => {},
						}
						continue;
					}
					match array_bytes::hex2bytes(name) {
						Ok(ref hex) if hex.len() > 4 => {
							if hex[0..4] != key_type.0 {
								continue;
							}
							let public = hex[4..].to_vec();
							public_keys.push(public);
						},
						_ => continue,
					}
				}
			}
		}

		Ok(public_keys)
	}

	/// Get a key pair for the given public key.
	///
	/// Returns `Ok(None)` if the key doesn't exist, `Ok(Some(_))` if the key exists or `Err(_)`
	/// when something failed.
	pub fn key_pair<Pair: AppPair>(
		&self,
		public: &<Pair as AppCrypto>::Public,
	) -> Result<Option<Pair>>
	where
		Pair::Generic: Clone + Send + Sync + 'static,
	{
		self.key_pair_by_type::<Pair::Generic>(IsWrappedBy::from_ref(public), Pair::ID)
			.map(|v| v.map(Into::into))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use sp_application_crypto::{ed25519, sr25519, AppPublic};
	use sp_core::{crypto::Ss58Codec, testing::SR25519, Pair};
	use std::{fs, str::FromStr};
	use tempfile::TempDir;

	const TEST_KEY_TYPE: KeyTypeId = KeyTypeId(*b"test");

	impl KeystoreInner {
		fn insert_ephemeral_from_seed<Pair: AppPair>(&mut self, seed: &str) -> Result<Pair>
		where
			Pair::Generic: Clone + Send + Sync + 'static,
		{
			self.insert_ephemeral_from_seed_by_type::<Pair::Generic>(seed, Pair::ID)
				.map(Into::into)
		}

		fn public_keys<Public: AppPublic>(&self) -> Result<Vec<Public>> {
			self.raw_public_keys(Public::ID).map(|v| {
				v.into_iter().filter_map(|k| Public::from_slice(k.as_slice()).ok()).collect()
			})
		}

		fn generate<Pair: AppPair>(&mut self) -> Result<Pair>
		where
			Pair::Generic: Clone + Send + Sync + 'static,
		{
			self.generate_by_type::<Pair::Generic>(Pair::ID).map(Into::into)
		}
	}

	#[test]
	fn replaced_key_file_phrase_is_not_served_from_the_pair_cache() {
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		let public = store.sr25519_generate_new(TEST_KEY_TYPE, None).unwrap();
		let sig = store.sr25519_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(sr25519::Pair::verify(&sig, b"msg", &public));

		// A replaced key file phrase misses the cache and fails to derive.
		let files: Vec<_> =
			fs::read_dir(temp_dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
		assert_eq!(files.len(), 1);
		let original = fs::read(&files[0]).unwrap();
		fs::write(&files[0], b"\"not a valid suri\"").unwrap();
		assert!(store.sr25519_sign(TEST_KEY_TYPE, &public, b"msg").is_err());

		fs::write(&files[0], &original).unwrap();
		let sig = store.sr25519_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(sr25519::Pair::verify(&sig, b"msg", &public));
	}

	#[test]
	#[cfg(feature = "ml-dsa-65")]
	fn post_quantum_keys_in_memory_and_on_disk() {
		use sp_core::ml_dsa65;
		let store = LocalKeystore::in_memory();
		let public = store.ml_dsa65_generate_new(TEST_KEY_TYPE, None).unwrap();
		assert_eq!(store.ml_dsa65_public_keys(TEST_KEY_TYPE), vec![public]);
		let sig = store.ml_dsa65_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa65::Pair::verify(&sig, b"msg", &public));
		// The second signature comes from the cached pair and verifies too.
		let sig = store.ml_dsa65_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa65::Pair::verify(&sig, b"msg", &public));

		// On disk, a post-quantum key file is named after a hash of the public key.
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		let public = store.ml_dsa65_generate_new(TEST_KEY_TYPE, None).unwrap();
		let classical = store.sr25519_generate_new(TEST_KEY_TYPE, None).unwrap();
		let names: Vec<String> = fs::read_dir(temp_dir.path())
			.unwrap()
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();
		assert_eq!(names.len(), 2);
		assert!(names.iter().all(|n| n.len() <= MAX_FILE_NAME_LEN));
		assert!(names.iter().any(|n| n.ends_with(HASHED_SUFFIX)));
		assert!(names.contains(
			&(array_bytes::bytes2hex("", &TEST_KEY_TYPE.0) +
				&array_bytes::bytes2hex("", classical.0))
		));

		// A fresh keystore on the same directory finds and uses both keys.
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		assert_eq!(store.ml_dsa65_public_keys(TEST_KEY_TYPE), vec![public]);
		assert!(store.has_keys(&[(public.to_raw_vec(), TEST_KEY_TYPE)]));
		let sig = store.ml_dsa65_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ml_dsa65::Pair::verify(&sig, b"msg", &public));
		assert!(store.sr25519_sign(TEST_KEY_TYPE, &classical, b"msg").unwrap().is_some());
		// Another key type doesn't see it.
		assert!(store.ml_dsa65_public_keys(KeyTypeId(*b"othr")).is_empty());

		// `insert` (SURI and public key) works too.
		let alice = ml_dsa65::Pair::from_string("//Alice", None).unwrap().public();
		store.insert(TEST_KEY_TYPE, "//Alice", alice.as_ref()).unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		assert_eq!(store.ml_dsa65_public_keys(TEST_KEY_TYPE).len(), 2);
		assert!(store.ml_dsa65_sign(TEST_KEY_TYPE, &alice, b"msg").unwrap().is_some());
	}

	#[test]
	#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
	fn hybrid_keys_in_memory_and_on_disk() {
		use sp_core::hybrid::ed25519_ml_dsa65;
		let store = LocalKeystore::in_memory();
		let public = store.ed25519_ml_dsa65_generate_new(TEST_KEY_TYPE, None).unwrap();
		assert_eq!(store.ed25519_ml_dsa65_public_keys(TEST_KEY_TYPE), vec![public]);
		let sig = store.ed25519_ml_dsa65_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ed25519_ml_dsa65::verify(&sig, b"msg", &public));
		// `sign_with` dispatches on the scheme's crypto id.
		let encoded = store
			.sign_with(TEST_KEY_TYPE, ed25519_ml_dsa65::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let decoded = ed25519_ml_dsa65::Signature::try_from(&encoded[..]).unwrap();
		assert!(ed25519_ml_dsa65::verify(&decoded, b"msg", &public));

		// On disk, the hybrid key file is named after a hash of the public key and survives
		// reopening the keystore.
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		let public = store.ed25519_ml_dsa65_generate_new(TEST_KEY_TYPE, None).unwrap();
		let names: Vec<String> = fs::read_dir(temp_dir.path())
			.unwrap()
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();
		assert_eq!(names.len(), 1);
		assert!(names[0].ends_with(HASHED_SUFFIX));
		assert!(names[0].len() <= MAX_FILE_NAME_LEN);
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		assert_eq!(store.ed25519_ml_dsa65_public_keys(TEST_KEY_TYPE), vec![public]);
		let sig = store.ed25519_ml_dsa65_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ed25519_ml_dsa65::verify(&sig, b"msg", &public));
	}

	#[test]
	#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
	fn hybrid_fn_dsa_keys_in_memory_and_on_disk() {
		use sp_core::hybrid::ed25519_fn_dsa512;
		let store = LocalKeystore::in_memory();
		let public = store.ed25519_fn_dsa512_generate_new(TEST_KEY_TYPE, None).unwrap();
		assert_eq!(store.ed25519_fn_dsa512_public_keys(TEST_KEY_TYPE), vec![public]);
		let sig = store.ed25519_fn_dsa512_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ed25519_fn_dsa512::verify(&sig, b"msg", &public));
		let encoded = store
			.sign_with(TEST_KEY_TYPE, ed25519_fn_dsa512::CRYPTO_ID, public.as_ref(), b"msg")
			.unwrap()
			.unwrap();
		let decoded = ed25519_fn_dsa512::Signature::try_from(&encoded[..]).unwrap();
		assert!(ed25519_fn_dsa512::verify(&decoded, b"msg", &public));

		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		let public = store.ed25519_fn_dsa512_generate_new(TEST_KEY_TYPE, None).unwrap();
		let names: Vec<String> = fs::read_dir(temp_dir.path())
			.unwrap()
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();
		assert_eq!(names.len(), 1);
		assert!(names[0].ends_with(HASHED_SUFFIX));
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		assert_eq!(store.ed25519_fn_dsa512_public_keys(TEST_KEY_TYPE), vec![public]);
		let sig = store.ed25519_fn_dsa512_sign(TEST_KEY_TYPE, &public, b"msg").unwrap().unwrap();
		assert!(ed25519_fn_dsa512::verify(&sig, b"msg", &public));
	}

	#[test]
	fn basic_store() {
		let temp_dir = TempDir::new().unwrap();
		let mut store = KeystoreInner::open(temp_dir.path(), None).unwrap();

		assert!(store.public_keys::<ed25519::AppPublic>().unwrap().is_empty());

		let key: ed25519::AppPair = store.generate().unwrap();
		let key2: ed25519::AppPair = store.key_pair(&key.public()).unwrap().unwrap();

		assert_eq!(key.public(), key2.public());

		assert_eq!(store.public_keys::<ed25519::AppPublic>().unwrap()[0], key.public());
	}

	#[test]
	fn has_keys_works() {
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();

		let key: ed25519::AppPair = store.0.write().generate().unwrap();
		let key2 = ed25519::Pair::generate().0;

		assert!(!store.has_keys(&[(key2.public().to_vec(), ed25519::AppPublic::ID)]));

		assert!(!store.has_keys(&[
			(key2.public().to_vec(), ed25519::AppPublic::ID),
			(key.public().to_raw_vec(), ed25519::AppPublic::ID),
		],));

		assert!(store.has_keys(&[(key.public().to_raw_vec(), ed25519::AppPublic::ID)]));
	}

	#[test]
	fn test_insert_ephemeral_from_seed() {
		let temp_dir = TempDir::new().unwrap();
		let mut store = KeystoreInner::open(temp_dir.path(), None).unwrap();

		let pair: ed25519::AppPair = store
			.insert_ephemeral_from_seed(
				"0x3d97c819d68f9bafa7d6e79cb991eebcd77d966c5334c0b94d9e1fa7ad0869dc",
			)
			.unwrap();
		assert_eq!(
			"5DKUrgFqCPV8iAXx9sjy1nyBygQCeiUYRFWurZGhnrn3HJCA",
			pair.public().to_ss58check()
		);

		drop(store);
		let store = KeystoreInner::open(temp_dir.path(), None).unwrap();
		// Keys generated from seed should not be persisted!
		assert!(store.key_pair::<ed25519::AppPair>(&pair.public()).unwrap().is_none());
	}

	#[test]
	fn password_being_used() {
		let password = String::from("password");
		let temp_dir = TempDir::new().unwrap();
		let mut store = KeystoreInner::open(
			temp_dir.path(),
			Some(FromStr::from_str(password.as_str()).unwrap()),
		)
		.unwrap();

		let pair: ed25519::AppPair = store.generate().unwrap();
		assert_eq!(
			pair.public(),
			store.key_pair::<ed25519::AppPair>(&pair.public()).unwrap().unwrap().public(),
		);

		// Without the password the key should not be retrievable
		let store = KeystoreInner::open(temp_dir.path(), None).unwrap();
		assert!(store.key_pair::<ed25519::AppPair>(&pair.public()).is_err());

		let store = KeystoreInner::open(
			temp_dir.path(),
			Some(FromStr::from_str(password.as_str()).unwrap()),
		)
		.unwrap();
		assert_eq!(
			pair.public(),
			store.key_pair::<ed25519::AppPair>(&pair.public()).unwrap().unwrap().public(),
		);
	}

	#[test]
	fn public_keys_are_returned() {
		let temp_dir = TempDir::new().unwrap();
		let mut store = KeystoreInner::open(temp_dir.path(), None).unwrap();

		let mut keys = Vec::new();
		for i in 0..10 {
			keys.push(store.generate::<ed25519::AppPair>().unwrap().public());
			keys.push(
				store
					.insert_ephemeral_from_seed::<ed25519::AppPair>(&format!(
						"0x3d97c819d68f9bafa7d6e79cb991eebcd7{}d966c5334c0b94d9e1fa7ad0869dc",
						i
					))
					.unwrap()
					.public(),
			);
		}

		// Generate a key of a different type
		store.generate::<sr25519::AppPair>().unwrap();

		keys.sort();
		let mut store_pubs = store.public_keys::<ed25519::AppPublic>().unwrap();
		store_pubs.sort();

		assert_eq!(keys, store_pubs);
	}

	#[test]
	fn store_unknown_and_extract_it() {
		let temp_dir = TempDir::new().unwrap();
		let store = KeystoreInner::open(temp_dir.path(), None).unwrap();

		let secret_uri = "//Alice";
		let key_pair = sr25519::AppPair::from_string(secret_uri, None).expect("Generates key pair");

		store
			.insert(SR25519, secret_uri, key_pair.public().as_ref())
			.expect("Inserts unknown key");

		let store_key_pair = store
			.key_pair_by_type::<sr25519::AppPair>(&key_pair.public(), SR25519)
			.expect("Gets key pair from keystore")
			.unwrap();

		assert_eq!(key_pair.public(), store_key_pair.public());
	}

	#[test]
	fn store_ignores_files_with_invalid_name() {
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();

		let file_name = temp_dir.path().join(array_bytes::bytes2hex("", &SR25519.0[..2]));
		fs::write(file_name, "test").expect("Invalid file is written");

		assert!(store.sr25519_public_keys(SR25519).is_empty());
	}

	#[test]
	fn generate_with_seed_is_not_stored() {
		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		let _alice_tmp_key = store.sr25519_generate_new(TEST_KEY_TYPE, Some("//Alice")).unwrap();

		assert_eq!(store.sr25519_public_keys(TEST_KEY_TYPE).len(), 1);

		drop(store);
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();
		assert_eq!(store.sr25519_public_keys(TEST_KEY_TYPE).len(), 0);
	}

	#[test]
	fn generate_can_be_fetched_in_memory() {
		let store = LocalKeystore::in_memory();
		store.sr25519_generate_new(TEST_KEY_TYPE, Some("//Alice")).unwrap();

		assert_eq!(store.sr25519_public_keys(TEST_KEY_TYPE).len(), 1);
		store.sr25519_generate_new(TEST_KEY_TYPE, None).unwrap();
		assert_eq!(store.sr25519_public_keys(TEST_KEY_TYPE).len(), 2);
	}

	#[test]
	#[cfg(target_family = "unix")]
	fn uses_correct_file_permissions_on_unix() {
		use std::os::unix::fs::PermissionsExt;

		let temp_dir = TempDir::new().unwrap();
		let store = LocalKeystore::open(temp_dir.path(), None).unwrap();

		let public = store.sr25519_generate_new(TEST_KEY_TYPE, None).unwrap();

		let path = store.0.read().key_file_path(public.as_ref(), TEST_KEY_TYPE).unwrap();
		let permissions = File::open(path).unwrap().metadata().unwrap().permissions();

		assert_eq!(0o100600, permissions.mode());
	}

	#[test]
	#[cfg(feature = "bls-experimental")]
	fn ecdsa_bls381_generate_with_none_works() {
		use sp_core::testing::ECDSA_BLS381;

		let store = LocalKeystore::in_memory();
		let ecdsa_bls381_key =
			store.ecdsa_bls381_generate_new(ECDSA_BLS381, None).expect("Cant generate key");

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

		let store = LocalKeystore::in_memory();
		let ecdsa_bls381_key = store
			.ecdsa_bls381_generate_new(ECDSA_BLS381, Some("//Alice"))
			.expect("Cant generate key");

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
}
