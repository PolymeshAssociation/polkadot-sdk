// This file is part of the Polymesh fork of Substrate.

// Copyright (C) Polymesh Association.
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

//! ML-DSA-65 (FIPS 204) post-quantum signatures.
//!
//! **Polymesh fork addition (proof of concept).** Not part of upstream Substrate.
//!
//! - Verification is pure Rust (RustCrypto `ml-dsa`) and runs inside the runtime; there is no host
//!   function.
//! - Signing is deterministic (FIPS 204 "deterministic variant") so test vectors are stable.
//!   Production wallets should use the default hedged variant; verification accepts both.
//! - Key derivation is hard-only: hard junctions hash the 32-byte seed (`ξ`) like ed25519. Soft
//!   derivation is not supported.

use crate::{
	crypto::{
		CryptoType, CryptoTypeId, DeriveError, DeriveJunction, Pair as TraitPair, PublicBytes,
		SecretStringError, SignatureBytes,
	},
	proof_of_possession::NonAggregatable,
};
use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, VerifyingKey};
use scale_info::TypeInfo;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// An identifier used to match public keys against ML-DSA-65 keys.
pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*b"md65");

/// The byte length of an encoded public key (FIPS 204, ML-DSA-65).
pub const PUBLIC_KEY_SERIALIZED_SIZE: usize = 1952;

/// The byte length of an encoded signature (FIPS 204, ML-DSA-65).
pub const SIGNATURE_SERIALIZED_SIZE: usize = 3309;

/// FIPS 204 context string used for every signature.
///
/// Empty for the PoC (maximises compatibility with HSM/KMS signers); domain separation of
/// transactions already comes from the signed payload (genesis hash, spec version, ...).
pub const CONTEXT: &[u8] = b"";

/// The 32-byte seed `ξ` of FIPS 204 `ML-DSA.KeyGen_internal`.
type Seed = [u8; 32];

#[doc(hidden)]
pub struct MlDsa65Tag;

/// An ML-DSA-65 public key.
pub type Public = PublicBytes<PUBLIC_KEY_SERIALIZED_SIZE, MlDsa65Tag>;

/// An ML-DSA-65 signature.
pub type Signature = SignatureBytes<SIGNATURE_SERIALIZED_SIZE, MlDsa65Tag>;

/// Proof of possession is a signature, as for ed25519.
pub type ProofOfPossession = Signature;

/// An ML-DSA-65 signature together with the public key that produced it.
///
/// ML-DSA has no public-key recovery, and account ids are a hash of the public key, so the key
/// must travel with the signature.
#[derive(
	Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug,
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct SignatureWithPublic {
	/// The signer's public key.
	pub public: Public,
	/// The signature.
	pub signature: Signature,
}

/// Verify an ML-DSA-65 signature. Never panics: malformed keys or signatures return `false`.
pub fn verify(sig: &Signature, message: &[u8], public: &Public) -> bool {
	let Ok(encoded_pk) = EncodedVerifyingKey::<MlDsa65>::try_from(AsRef::<[u8]>::as_ref(public))
	else {
		return false;
	};
	let vk = VerifyingKey::<MlDsa65>::decode(&encoded_pk);
	let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(AsRef::<[u8]>::as_ref(sig)) else {
		return false;
	};
	vk.verify_with_context(message, CONTEXT, &sig)
}

/// An ML-DSA-65 key pair.
#[derive(Clone)]
pub struct Pair {
	seed: Seed,
	public: Public,
	secret: ExpandedSigningKey<MlDsa65>,
}

/// Derive a single hard junction (hash-only, as for ed25519).
fn derive_hard_junction(secret_seed: &Seed, cc: &[u8; 32]) -> Seed {
	("MlDsa65HDKD", secret_seed, cc).using_encoded(sp_crypto_hashing::blake2_256)
}

impl TraitPair for Pair {
	type Public = Public;
	type Seed = Seed;
	type Signature = Signature;
	type ProofOfPossession = ProofOfPossession;

	fn from_seed_slice(seed_slice: &[u8]) -> Result<Pair, SecretStringError> {
		let seed: Seed = seed_slice.try_into().map_err(|_| SecretStringError::InvalidSeedLength)?;
		let secret = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
		let encoded = secret.verifying_key().encode();
		let mut public = [0u8; PUBLIC_KEY_SERIALIZED_SIZE];
		public.copy_from_slice(encoded.as_slice());
		Ok(Pair { seed, public: Public::from_raw(public), secret })
	}

	fn derive<Iter: Iterator<Item = DeriveJunction>>(
		&self,
		path: Iter,
		_seed: Option<Seed>,
	) -> Result<(Pair, Option<Seed>), DeriveError> {
		let mut acc = self.seed;
		for j in path {
			match j {
				DeriveJunction::Soft(_cc) => return Err(DeriveError::SoftKeyInPath),
				DeriveJunction::Hard(cc) => acc = derive_hard_junction(&acc, &cc),
			}
		}
		Ok((Self::from_seed(&acc), Some(acc)))
	}

	fn public(&self) -> Public {
		self.public
	}

	#[cfg(feature = "full_crypto")]
	fn sign(&self, message: &[u8]) -> Signature {
		let sig = self
			.secret
			.sign_deterministic(message, CONTEXT)
			.expect("context is shorter than 255 bytes; rejection sampling failure is negligible");
		let encoded = sig.encode();
		let mut raw = [0u8; SIGNATURE_SERIALIZED_SIZE];
		raw.copy_from_slice(encoded.as_slice());
		Signature::from_raw(raw)
	}

	fn verify<M: AsRef<[u8]>>(sig: &Signature, message: M, public: &Public) -> bool {
		verify(sig, message.as_ref(), public)
	}

	fn to_raw_vec(&self) -> Vec<u8> {
		self.seed.to_vec()
	}
}

impl Pair {
	/// Get the seed for this key.
	pub fn seed(&self) -> Seed {
		self.seed
	}

	/// Sign and bundle the public key, ready for `MultiSignature`.
	#[cfg(feature = "full_crypto")]
	pub fn sign_with_public(&self, message: &[u8]) -> SignatureWithPublic {
		SignatureWithPublic { public: self.public, signature: TraitPair::sign(self, message) }
	}
}

impl CryptoType for Public {
	type Pair = Pair;
}

impl CryptoType for Signature {
	type Pair = Pair;
}

impl CryptoType for Pair {
	type Pair = Pair;
}

impl NonAggregatable for Pair {}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::crypto::DEV_PHRASE;

	#[test]
	fn sign_verify_roundtrip() {
		let pair = Pair::from_seed(&[7u8; 32]);
		let msg = b"polymesh pq poc";
		let sig = pair.sign(msg);
		assert!(Pair::verify(&sig, msg, &pair.public()));
		assert!(!Pair::verify(&sig, b"other message", &pair.public()));
		let other = Pair::from_seed(&[8u8; 32]);
		assert!(!Pair::verify(&sig, msg, &other.public()));
	}

	#[test]
	fn deterministic_keys_and_signatures() {
		let a = Pair::from_seed(&[1u8; 32]);
		let b = Pair::from_seed(&[1u8; 32]);
		assert_eq!(a.public(), b.public());
		assert_eq!(a.sign(b"m"), b.sign(b"m"));
	}

	#[test]
	fn malformed_input_does_not_panic() {
		let pair = Pair::from_seed(&[3u8; 32]);
		let mut sig = pair.sign(b"m");
		// Corrupt the hint section at the end of the signature.
		for b in sig.0[SIGNATURE_SERIALIZED_SIZE - 80..].iter_mut() {
			*b = 0xff;
		}
		assert!(!Pair::verify(&sig, b"m", &pair.public()));
		assert!(!Pair::verify(
			&Signature::from_raw([0xffu8; SIGNATURE_SERIALIZED_SIZE]),
			b"m",
			&pair.public()
		));
		assert!(!Pair::verify(
			&pair.sign(b"m"),
			b"m",
			&Public::from_raw([0xffu8; PUBLIC_KEY_SERIALIZED_SIZE])
		));
	}

	#[test]
	fn hard_derivation_only() {
		let root = Pair::from_string(DEV_PHRASE, None).unwrap();
		let alice = Pair::from_string(&format!("{}//Alice", DEV_PHRASE), None).unwrap();
		assert_ne!(root.public(), alice.public());
		assert!(Pair::from_string(&format!("{}/soft", DEV_PHRASE), None).is_err());
	}

	#[test]
	fn sizes() {
		let pair = Pair::from_seed(&[9u8; 32]);
		let s = pair.sign_with_public(b"m");
		assert_eq!(s.encode().len(), PUBLIC_KEY_SERIALIZED_SIZE + SIGNATURE_SERIALIZED_SIZE);
	}
}
