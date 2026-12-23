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

//! Hybrid ed25519 + post-quantum signatures ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)).
//!
//! Both halves sign the message representative
//! `M' = "CompositeAlgorithmSignatures2025" || Label || 0x00 || SHA-512(M)` (RFC 10073 §2.1,
//! empty context); the post-quantum half signs `M'` with the FIPS 204 / draft FIPS 206 context
//! `Label`. Keys come from one 64-byte [`crate::pq::Seed`]: the ed25519 half from
//! `seed.key_seed(*b"he25")`, the post-quantum half from `seed.key_seed(CRYPTO_ID)` inside its own
//! scheme. Hard derivation only.

use alloc::vec::Vec;

/// RFC 10073 `Prefix`.
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The message representative of `message` under `label` with empty context (RFC 10073 §2.1):
/// `Prefix || Label || 0x00 || SHA-512(message)`.
pub fn message_representative(label: &str, message: &[u8]) -> Vec<u8> {
	let mut m_prime = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + 64);
	m_prime.extend_from_slice(COMPOSITE_PREFIX);
	m_prime.extend_from_slice(label.as_bytes());
	m_prime.push(0);
	m_prime.extend_from_slice(&sp_crypto_hashing::sha2_512(message));
	m_prime
}

/// The items of a hybrid parameter-set module.
macro_rules! impl_hybrid {
	(
		pq: $pq:ident,
		tag: $tag:ident,
		crypto_id: $crypto_id:literal,
		label: $label:literal,
		hdkd: $hdkd:literal $(,)?
	) => {
		use crate::{
			crypto::{
				CryptoType, CryptoTypeId, DeriveError, DeriveJunction, Pair as TraitPair,
				PublicBytes, SecretStringError, SignatureBytes,
			},
			ed25519,
			pq::{self, Seed},
			proof_of_possession::NonAggregatable,
			$pq as pq_scheme,
		};
		use alloc::vec::Vec;

		/// An identifier used to match public keys against keys of this scheme.
		pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*$crypto_id);

		/// The RFC 10073 label of this hybrid scheme.
		pub const LABEL: &str = $label;

		/// The byte length of an encoded public key: ed25519 key then post-quantum key.
		pub const PUBLIC_KEY_LEN: usize = 32 + pq_scheme::PUBLIC_KEY_SERIALIZED_SIZE;

		/// The byte length of an encoded signature: ed25519 signature then post-quantum signature.
		pub const SIGNATURE_LEN: usize = 64 + pq_scheme::SIGNATURE_SERIALIZED_SIZE;

		#[doc(hidden)]
		pub struct $tag;

		/// A hybrid public key.
		pub type Public = PublicBytes<PUBLIC_KEY_LEN, $tag>;

		/// A hybrid signature.
		pub type Signature = SignatureBytes<SIGNATURE_LEN, $tag>;

		/// Proof of possession is a signature, as for ed25519.
		pub type ProofOfPossession = Signature;

		/// Verify a signature over `message`: both halves over the message representative, the
		/// post-quantum half with context [`LABEL`]. Never panics.
		pub fn verify(signature: &Signature, message: &[u8], public: &Public) -> bool {
			let m_prime = crate::hybrid::message_representative(LABEL, message);
			let Ok(ed_public) = ed25519::Public::try_from(&public.0[..32]) else {
				return false;
			};
			let Ok(ed_signature) = ed25519::Signature::try_from(&signature.0[..64]) else {
				return false;
			};
			let Ok(pq_public) = pq_scheme::Public::try_from(&public.0[32..]) else {
				return false;
			};
			let Ok(pq_signature) = pq_scheme::Signature::try_from(&signature.0[64..]) else {
				return false;
			};
			ed25519::Pair::verify(&ed_signature, &m_prime, &ed_public) &&
				pq_scheme::verify_with_context(
					&pq_signature,
					&m_prime,
					LABEL.as_bytes(),
					&pq_public,
				)
		}

		/// A hybrid key pair.
		#[derive(Clone)]
		pub struct Pair {
			seed: Seed,
			#[allow(dead_code)]
			ed: ed25519::Pair,
			#[allow(dead_code)]
			pq: pq_scheme::Pair,
			public: Public,
		}

		impl TraitPair for Pair {
			type Public = Public;
			type Seed = Seed;
			type Signature = Signature;
			type ProofOfPossession = ProofOfPossession;

			/// Make a key pair from a 64-byte seed (see [`crate::pq`]).
			fn from_seed_slice(seed_slice: &[u8]) -> Result<Pair, SecretStringError> {
				let seed = Seed(
					seed_slice
						.try_into()
						.map_err(|_| SecretStringError::InvalidSeedLength)?,
				);
				let ed_seed = seed.key_seed(CryptoTypeId(*b"he25"));
				let ed = ed25519::Pair::from_seed(&ed_seed);
				let pq = <pq_scheme::Pair as TraitPair>::from_seed_slice(seed.as_ref())?;
				let mut raw = [0u8; PUBLIC_KEY_LEN];
				raw[..32].copy_from_slice(ed.public().as_ref());
				raw[32..].copy_from_slice(pq.public().as_ref());
				Ok(Pair { seed, ed, pq, public: Public::from_raw(raw) })
			}

			/// Derive a child key from a series of given junctions. Hard junctions only.
			fn derive<Iter: Iterator<Item = DeriveJunction>>(
				&self,
				path: Iter,
				_seed: Option<Seed>,
			) -> Result<(Pair, Option<Seed>), DeriveError> {
				let mut path = path.peekable();
				if path.peek().is_none() {
					return Ok((self.clone(), Some(self.seed)));
				}
				let mut acc = self.seed;
				for j in path {
					match j {
						DeriveJunction::Soft(_cc) => return Err(DeriveError::SoftKeyInPath),
						DeriveJunction::Hard(cc) => {
							acc = pq::derive_hard_junction($hdkd, &acc, &cc)
						},
					}
				}
				Ok((Self::from_seed(&acc), Some(acc)))
			}

			fn public(&self) -> Public {
				self.public
			}

			/// Sign `message`: both halves over the message representative.
			#[cfg(feature = "full_crypto")]
			fn sign(&self, message: &[u8]) -> Signature {
				let m_prime = crate::hybrid::message_representative(LABEL, message);
				let mut raw = [0u8; SIGNATURE_LEN];
				raw[..64].copy_from_slice(self.ed.sign(&m_prime).as_ref());
				raw[64..].copy_from_slice(
					self.pq.sign_with_context(&m_prime, LABEL.as_bytes()).as_ref(),
				);
				Signature::from_raw(raw)
			}

			fn verify<M: AsRef<[u8]>>(sig: &Signature, message: M, public: &Public) -> bool {
				verify(sig, message.as_ref(), public)
			}

			/// The 64-byte seed.
			fn to_raw_vec(&self) -> Vec<u8> {
				self.seed.0.to_vec()
			}
		}

		impl Pair {
			/// Get the seed for this key.
			pub fn seed(&self) -> Seed {
				self.seed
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

			fn seed(b: u8) -> Seed {
				Seed([b; crate::pq::SEED_LEN])
			}

			#[test]
			fn sign_verify_roundtrip() {
				let pair = Pair::from_seed(&seed(7));
				let sig = pair.sign(b"message");
				assert!(Pair::verify(&sig, b"message", &pair.public()));
				assert!(!Pair::verify(&sig, b"other", &pair.public()));
				let other = Pair::from_seed(&seed(8));
				assert!(!Pair::verify(&sig, b"message", &other.public()));
			}

			#[test]
			fn flipping_a_byte_in_either_half_fails() {
				let pair = Pair::from_seed(&seed(7));
				let sig = pair.sign(b"message");
				let mut bad_ed = sig;
				bad_ed.0[0] ^= 1;
				assert!(!verify(&bad_ed, b"message", &pair.public()));
				let mut bad_pq = sig;
				bad_pq.0[SIGNATURE_LEN / 2] ^= 1;
				assert!(!verify(&bad_pq, b"message", &pair.public()));
			}

			#[test]
			fn hard_derivation_only() {
				let alice = Pair::from_string("//Alice", None).unwrap();
				let child = Pair::from_string("//Alice//1", None).unwrap();
				assert_ne!(alice.public(), child.public());
				assert!(Pair::from_string("//Alice/soft", None).is_err());
			}

			#[test]
			fn pq_half_matches_scheme_pair() {
				// Same seed, same `key_seed`: the post-quantum half is the scheme pair's key.
				let (pair, seed) = Pair::from_string_with_seed("//Alice", None).unwrap();
				let scheme = pq_scheme::Pair::from_seed(&seed.unwrap());
				assert_eq!(&pair.public().0[32..], &scheme.public().0[..]);
				assert_eq!(pair.to_raw_vec(), scheme.to_raw_vec());
			}
		}
	};
}

/// Ed25519 + FN-DSA-512 hybrid signatures (RFC 10073 construction; the label is not registered
/// there).
#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
pub mod ed25519_fn_dsa512 {
	impl_hybrid!(
		pq: fn_dsa512,
		tag: Ed25519FnDsa512Tag,
		crypto_id: b"ef51",
		label: "COMPSIG-FNDSA512-Ed25519-SHA512",
		hdkd: "Ed25519FnDsa512HDKD",
	);

	#[cfg(test)]
	mod alice_vector {
		use super::*;
		use crate::crypto::Pair as _;

		#[test]
		fn alice_public_key_hash() {
			let public = Pair::from_string("//Alice", None).unwrap().public();
			assert_eq!(
				array_bytes::bytes2hex("", sp_crypto_hashing::blake2_256(public.as_ref())),
				"a28aee479c70b48f0418ec48ea55eb4f6b7b2386524295da62a9c041b4738cd9",
			);
		}
	}
}

/// Ed25519 + ML-DSA-65 hybrid signatures (RFC 10073, `COMPSIG-MLDSA65-Ed25519-SHA512`).
#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
pub mod ed25519_ml_dsa65 {
	impl_hybrid!(
		pq: ml_dsa65,
		tag: Ed25519MlDsa65Tag,
		crypto_id: b"em65",
		label: "COMPSIG-MLDSA65-Ed25519-SHA512",
		hdkd: "Ed25519MlDsa65HDKD",
	);

	#[cfg(test)]
	mod alice_vector {
		use super::*;
		use crate::crypto::Pair as _;

		#[test]
		fn alice_public_key_hash() {
			let public = Pair::from_string("//Alice", None).unwrap().public();
			assert_eq!(
				array_bytes::bytes2hex("", sp_crypto_hashing::blake2_256(public.as_ref())),
				"8b1d18e5ca010d951b5a08e2462f7036d5e472c4dee85af6e735355cd0ce7b49",
			);
		}
	}
}
