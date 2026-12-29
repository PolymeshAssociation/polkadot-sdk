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

//! Parts shared by the post-quantum signature schemes: ML-DSA-44, ML-DSA-65 and ML-DSA-87
//! (`ml_dsa44`, `ml_dsa65`, `ml_dsa87`), FN-DSA-512 and FN-DSA-1024 (`fn_dsa512`,
//! `fn_dsa1024`), and SLH-DSA-SHA2-128s, -192s and -256s (`slh_dsa_sha2_128s`,
//! `slh_dsa_sha2_192s`, `slh_dsa_sha2_256s`). Each has its own Cargo feature (`ml-dsa-44`, ...);
//! `pq-recommended` enables ML-DSA-65 and ML-DSA-87, `pq-extended` the lattice schemes and
//! `pq-hash-based` the SLH-DSA sets.
//!
//! # Seeds
//!
//! A post-quantum key pair is generated from a 64-byte [`Seed`]. `Pair::from_phrase` fills the
//! seed type from the 64-byte BIP-39 seed, so a post-quantum key uses all of it. The classical
//! key types (ed25519, sr25519, ECDSA) take only its first 32 bytes, which are therefore their
//! secret keys for the same phrase. A post-quantum key generated from all 64 bytes stays secret
//! when a classical key from the same phrase is broken (for example by a quantum computer).
//!
//! Each scheme derives its 32-byte key-generation seed (FIPS 204 `ξ`) with
//! [`Seed::key_seed`], so one seed gives independent keys for every scheme. SLH-DSA expands it
//! to the FIPS 205 inputs `SK.seed`, `SK.prf` and `PK.seed`.
//!
//! # Derivation
//!
//! Only hard derivation is supported (as for ed25519): a hard junction hashes the whole 64-byte
//! seed with blake2-512.

use crate::crypto::CryptoTypeId;

/// Domain string of the key-generation seed ([`Seed::key_seed`]).
pub const SEED_DOMAIN: &[u8] = b"substrate:pq-seed:";

/// The length of a post-quantum key pair's [`Seed`].
pub const SEED_LEN: usize = 64;

/// The 64-byte seed of a post-quantum key pair.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seed(pub [u8; SEED_LEN]);

impl Seed {
	/// The 32-byte key-generation seed of the scheme with crypto id `id`:
	/// `blake2_256(SEED_DOMAIN || id || seed)`.
	pub fn key_seed(&self, id: CryptoTypeId) -> [u8; 32] {
		let mut data = [0u8; SEED_DOMAIN.len() + 4 + SEED_LEN];
		data[..SEED_DOMAIN.len()].copy_from_slice(SEED_DOMAIN);
		data[SEED_DOMAIN.len()..SEED_DOMAIN.len() + 4].copy_from_slice(&id.0);
		data[SEED_DOMAIN.len() + 4..].copy_from_slice(&self.0);
		sp_crypto_hashing::blake2_256(&data)
	}
}

impl Default for Seed {
	fn default() -> Self {
		Self([0u8; SEED_LEN])
	}
}

impl From<[u8; SEED_LEN]> for Seed {
	fn from(x: [u8; SEED_LEN]) -> Self {
		Self(x)
	}
}

impl AsRef<[u8]> for Seed {
	fn as_ref(&self) -> &[u8] {
		&self.0[..]
	}
}

impl AsMut<[u8]> for Seed {
	fn as_mut(&mut self) -> &mut [u8] {
		&mut self.0[..]
	}
}

impl core::fmt::Debug for Seed {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.write_str("Seed(<secret>)")
	}
}

/// Derive a single hard junction: `blake2_512(SCALE((tag, seed, cc)))`.
pub(crate) fn derive_hard_junction(tag: &'static str, seed: &Seed, cc: &[u8; 32]) -> Seed {
	use codec::Encode;
	Seed((tag, &seed.0, cc).using_encoded(sp_crypto_hashing::blake2_512))
}

/// Fresh signing randomness from the OS RNG under `std`, else `None` (the scheme then signs
/// with its deterministic fallback).
#[cfg(feature = "full_crypto")]
pub(crate) fn signing_rnd() -> Option<[u8; 32]> {
	#[cfg(feature = "std")]
	{
		use rand::RngCore;
		let mut rnd = [0u8; 32];
		rand::rngs::OsRng.fill_bytes(&mut rnd);
		Some(rnd)
	}
	#[cfg(not(feature = "std"))]
	{
		None
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn key_seed_depends_on_scheme_and_whole_seed() {
		let seed = Seed([7; SEED_LEN]);
		let a = seed.key_seed(CryptoTypeId(*b"md65"));
		assert_ne!(a, seed.key_seed(CryptoTypeId(*b"md87")));
		let mut other = seed;
		other.0[SEED_LEN - 1] ^= 1;
		assert_ne!(a, other.key_seed(CryptoTypeId(*b"md65")));
	}

	#[test]
	fn hard_junctions_use_the_whole_seed() {
		let seed = Seed([7; SEED_LEN]);
		let mut other = seed;
		other.0[SEED_LEN - 1] ^= 1;
		let cc = [1u8; 32];
		assert_ne!(derive_hard_junction("T", &seed, &cc), derive_hard_junction("T", &other, &cc));
		assert_ne!(derive_hard_junction("T", &seed, &cc), derive_hard_junction("U", &seed, &cc));
	}
}

/// Cross-implementation vectors: the Polymesh `polymesh-signatures` crate (polymesh-api) checks
/// the same values, so both generate the same keys from the same secret.
#[cfg(all(test, feature = "ml-dsa-65", feature = "ml-dsa-87", feature = "fn-dsa-512"))]
mod vectors {
	use crate::crypto::Pair;

	#[test]
	fn dev_alice_public_keys() {
		let h = |b: &[u8]| array_bytes::bytes2hex("", sp_crypto_hashing::blake2_256(b));
		let got = [
			h(&crate::ml_dsa65::Pair::from_string("//Alice", None).unwrap().public().0),
			h(&crate::ml_dsa87::Pair::from_string("//Alice", None).unwrap().public().0),
			h(&crate::fn_dsa512::Pair::from_string("//Alice", None).unwrap().public().0),
		];
		assert_eq!(
			got,
			[
				"7498498f55adf535b36d576657f6fd81736741be420034c9c12698ec13ae4d94",
				"e32ee812da65422c60c9c8a067a89078b01416605220c15c1dfd65ab499b67cb",
				"caee565bf2ec32de7b81cfb8556af23d42e7ab1bd94f0aaf99b0f2048344f335",
			]
		);
	}
}

/// `//Alice` SLH-DSA public keys, pinned so other implementations can check theirs.
#[cfg(all(
	test,
	feature = "slh-dsa-sha2-128s",
	feature = "slh-dsa-sha2-192s",
	feature = "slh-dsa-sha2-256s"
))]
mod slh_dsa_vectors {
	use crate::crypto::Pair;

	#[test]
	fn dev_alice_public_keys() {
		let h = |b: &[u8]| array_bytes::bytes2hex("", b);
		let got = [
			h(&crate::slh_dsa_sha2_128s::Pair::from_string("//Alice", None).unwrap().public().0),
			h(&crate::slh_dsa_sha2_192s::Pair::from_string("//Alice", None).unwrap().public().0),
			h(&crate::slh_dsa_sha2_256s::Pair::from_string("//Alice", None).unwrap().public().0),
		];
		assert_eq!(
			got,
			[
				"eb0852a399150fe923f4088c3c9e861251dd77d8db9f10f78209479de2b630ff",
				"4ada202342ecd04ea078ce3b810e2fe7c6f21dd9b3e571af7a4512dcfaf75ee0\
				 e7cd408ead161e2c08ac64f7af23d45b",
				"77cbe9d829143813c7a8f7660ee8bedc5a23865f906560f14babb05de319efb6\
				 2af368f07913e035155edfdf2b891ba722cc046af0c0f4cf43c54ab9c6cafe87",
			]
		);
	}
}
