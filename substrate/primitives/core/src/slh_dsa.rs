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

//! The code shared by the SLH-DSA parameter sets ([`crate::slh_dsa_sha2_128s`],
//! [`crate::slh_dsa_sha2_192s`], [`crate::slh_dsa_sha2_256s`]).

/// The items of an SLH-DSA parameter-set module, on RustCrypto `slh-dsa`. `n` is the FIPS 205
/// security parameter in bytes. `fips205` names the matching `fips205` module and `acvp` the
/// vector file under `src/slh_dsa`, both used by the tests.
macro_rules! impl_slh_dsa {
	(
		name: $name:literal,
		params: $params:ident,
		fips205: $fips205:ident,
		tag: $tag:ident,
		crypto_id: $crypto_id:literal,
		hdkd: $hdkd:literal,
		keygen_domain: $keygen_domain:literal,
		acvp: $acvp:literal,
		n: $n:literal,
		public_size: $public_size:literal,
		signature_size: $signature_size:literal $(,)?
	) => {
		use crate::{
			crypto::{
				CryptoType, CryptoTypeId, DeriveError, DeriveJunction, Pair as TraitPair,
				PublicBytes, SecretStringError, SignatureBytes,
			},
			pq::{self, Seed},
			proof_of_possession::NonAggregatable,
		};
		use ::slh_dsa::{signature::Keypair, $params as Params, SigningKey, VerifyingKey};
		use alloc::vec::Vec;
		use codec::Encode;

		/// An identifier used to match public keys against keys of this scheme.
		pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*$crypto_id);

		/// The FIPS 205 security parameter `n`: the byte length of `SK.seed`, `SK.prf`, `PK.seed`
		/// and `PK.root`.
		pub const N: usize = $n;

		/// The byte length of an encoded public key, `PK.seed || PK.root`.
		pub const PUBLIC_KEY_SERIALIZED_SIZE: usize = $public_size;

		/// The byte length of an encoded signature.
		pub const SIGNATURE_SERIALIZED_SIZE: usize = $signature_size;

		const _: () = assert!(PUBLIC_KEY_SERIALIZED_SIZE == 2 * N);

		/// The FIPS 205 context string of [`TraitPair::sign`] and [`TraitPair::verify`]: empty.
		pub const CONTEXT: &[u8] = b"";

		#[doc(hidden)]
		pub struct $tag;

		#[doc = concat!("An ", $name, " public key.")]
		pub type Public = PublicBytes<PUBLIC_KEY_SERIALIZED_SIZE, $tag>;

		#[doc = concat!("An ", $name, " signature.")]
		pub type Signature = SignatureBytes<SIGNATURE_SERIALIZED_SIZE, $tag>;

		/// Proof of possession is a signature, as for ed25519.
		pub type ProofOfPossession = Signature;

		/// Verify a signature made with the empty context [`CONTEXT`]. Never panics.
		pub fn verify(signature: &Signature, message: &[u8], public: &Public) -> bool {
			verify_with_context(signature, message, CONTEXT, public)
		}

		/// Verify a signature made with the FIPS 205 context `ctx` (at most 255 bytes). Never
		/// panics: longer contexts return `false`.
		pub fn verify_with_context(
			signature: &Signature,
			message: &[u8],
			ctx: &[u8],
			public: &Public,
		) -> bool {
			let (Ok(vk), Ok(sig)) = (
				VerifyingKey::<Params>::try_from(&public.0[..]),
				::slh_dsa::Signature::<Params>::try_from(&signature.0[..]),
			) else {
				return false;
			};
			vk.try_verify_with_context(message, ctx, &sig).is_ok()
		}

		/// Always `false`. SLH-DSA has no known class of public keys anyone can sign for.
		pub fn is_degenerate(_public: &Public) -> bool {
			false
		}

		/// The FIPS 205 key-generation inputs `SK.seed`, `SK.prf` and `PK.seed`: the first `N`
		/// bytes of `blake2_256(SCALE((keygen_domain, i, key_seed)))` for `i = 0, 1, 2`.
		fn keygen_seeds(key_seed: &[u8; 32]) -> [[u8; N]; 3] {
			core::array::from_fn(|i| {
				let h = ($keygen_domain, i as u8, key_seed)
					.using_encoded(sp_crypto_hashing::blake2_256);
				let mut out = [0u8; N];
				out.copy_from_slice(&h[..N]);
				out
			})
		}

		#[doc = concat!("An ", $name, " key pair.")]
		#[derive(Clone)]
		pub struct Pair {
			seed: Seed,
			#[allow(dead_code)]
			key_seed: [u8; 32],
			public: Public,
			#[allow(dead_code)]
			secret: SigningKey<Params>,
		}

		impl TraitPair for Pair {
			type Public = Public;
			type Seed = Seed;
			type Signature = Signature;
			type ProofOfPossession = ProofOfPossession;

			/// Make a key pair from a 64-byte seed (see [`crate::pq`]). FIPS 205
			/// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` on the outputs of `keygen_seeds`
			/// for `seed.key_seed(CRYPTO_ID)`.
			fn from_seed_slice(seed_slice: &[u8]) -> Result<Pair, SecretStringError> {
				let seed =
					Seed(seed_slice.try_into().map_err(|_| SecretStringError::InvalidSeedLength)?);
				let key_seed = seed.key_seed(CRYPTO_ID);
				let [sk_seed, sk_prf, pk_seed] = keygen_seeds(&key_seed);
				let secret = SigningKey::<Params>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
				let mut raw = [0u8; PUBLIC_KEY_SERIALIZED_SIZE];
				raw.copy_from_slice(&secret.verifying_key().to_bytes());
				Ok(Pair { seed, key_seed, public: Public::from_raw(raw), secret })
			}

			/// Derive a child key from a series of given junctions. Hard junctions only.
			fn derive<Iter: Iterator<Item = DeriveJunction>>(
				&self,
				path: Iter,
				_seed: Option<Seed>,
			) -> Result<(Pair, Option<Seed>), DeriveError> {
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

			/// Sign a message with the empty context [`CONTEXT`], hedged (fresh randomness from
			/// the OS RNG) under `std`, else deterministic.
			#[cfg(feature = "full_crypto")]
			fn sign(&self, message: &[u8]) -> Signature {
				self.sign_with_context(message, CONTEXT)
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

			/// Sign `message` with the FIPS 205 context `ctx` (at most 255 bytes). Hedged
			/// (`opt_rand` from the OS RNG, the FIPS 205 default) under `std`; without an OS RNG,
			/// the deterministic variant.
			///
			/// # Panics
			///
			/// If `ctx` is longer than 255 bytes.
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Signature {
				assert!(ctx.len() <= 255, "context longer than 255 bytes");
				let rnd = pq::signing_rnd().map(|r| {
					let mut out = [0u8; N];
					out.copy_from_slice(&r[..N]);
					out
				});
				self.sign_with_rnd(message, ctx, rnd).expect("the context is at most 255 bytes")
			}

			/// Sign with `opt_rand = rnd`, or with `opt_rand = PK.seed` (the FIPS 205
			/// deterministic variant) for `None`. `None` for a context longer than 255 bytes.
			///
			/// **For known-answer tests.** Signers should use fresh randomness
			/// ([`TraitPair::sign`], [`Self::sign_with_context`]).
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_rnd(
				&self,
				message: &[u8],
				ctx: &[u8],
				rnd: Option<[u8; N]>,
			) -> Option<Signature> {
				let sig = self
					.secret
					.try_sign_with_context(message, ctx, rnd.as_ref().map(|r| &r[..]))
					.ok()?;
				let mut raw = [0u8; SIGNATURE_SERIALIZED_SIZE];
				raw.copy_from_slice(&sig.to_bytes());
				Some(Signature::from_raw(raw))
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
			use serde_json::Value;

			fn seed(b: u8) -> Seed {
				Seed([b; pq::SEED_LEN])
			}

			fn hex(v: &Value) -> Vec<u8> {
				array_bytes::hex2bytes(v.as_str().unwrap()).unwrap()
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
			fn signing_is_hedged_and_none_rnd_is_deterministic() {
				let pair = Pair::from_seed(&seed(7));
				let (a, b) = (pair.sign(b"m"), pair.sign(b"m"));
				assert_ne!(a, b);
				assert!(verify(&a, b"m", &pair.public()) && verify(&b, b"m", &pair.public()));
				let d = pair.sign_with_rnd(b"m", CONTEXT, None).unwrap();
				assert_eq!(d, pair.sign_with_rnd(b"m", CONTEXT, None).unwrap());
				assert!(verify(&d, b"m", &pair.public()));
				let k = pair.sign_with_rnd(b"m", CONTEXT, Some([3; N])).unwrap();
				assert_ne!(k, d);
				assert!(verify(&k, b"m", &pair.public()));
			}

			#[test]
			fn context_separates_signatures() {
				let pair = Pair::from_seed(&seed(8));
				let sig = pair.sign_with_context(b"m", b"ctx-a");
				assert!(verify_with_context(&sig, b"m", b"ctx-a", &pair.public()));
				assert!(!verify_with_context(&sig, b"m", b"ctx-b", &pair.public()));
				assert!(!verify(&sig, b"m", &pair.public()));
				assert!(!verify_with_context(&sig, b"m", &[0u8; 256], &pair.public()));
				assert!(pair.sign_with_rnd(b"m", &[0u8; 256], None).is_none());
			}

			#[test]
			fn rejects_modified_signatures_and_keys() {
				let pair = Pair::from_seed(&seed(9));
				let sig = pair.sign_with_rnd(b"m", CONTEXT, None).unwrap();
				for i in 0..32 {
					let mut bad = sig;
					bad.0[(i * 7919 + 13) % SIGNATURE_SERIALIZED_SIZE] ^= 1 << (i % 8);
					assert!(!verify(&bad, b"m", &pair.public()));
				}
				assert!(!verify(
					&Signature::from_raw([0xff; SIGNATURE_SERIALIZED_SIZE]),
					b"m",
					&pair.public()
				));
				for i in 0..PUBLIC_KEY_SERIALIZED_SIZE {
					let mut bad = pair.public();
					bad.0[i] ^= 0x80;
					assert!(!verify(&sig, b"m", &bad));
				}
				assert!(Signature::try_from(&sig.0[1..]).is_err());
				assert!(!is_degenerate(&pair.public()));
			}

			#[test]
			fn seeds_and_derivation() {
				// The key depends on the whole 64-byte seed.
				let mut s = seed(7);
				s.0[63] ^= 1;
				assert_ne!(Pair::from_seed(&s).public(), Pair::from_seed(&seed(7)).public());
				assert!(Pair::from_seed_slice(&[7u8; 32]).is_err());
				// `from_phrase` uses the whole 64-byte BIP-39 seed.
				let (p, phrase_seed) = Pair::from_phrase(DEV_PHRASE, None).unwrap();
				assert_eq!(Pair::from_seed(&phrase_seed).public(), p.public());
				// Hard derivation only.
				let alice = Pair::from_string("//Alice", None).unwrap();
				assert_ne!(alice.public(), p.public());
				assert!(Pair::from_string("//Alice/soft", None).is_err());
				assert_eq!(alice.to_raw_vec().len(), pq::SEED_LEN);
				// The three key-generation inputs differ.
				let [a, b, c] = keygen_seeds(&alice.key_seed);
				assert!(a != b && b != c && a != c);
			}

			/// NIST ACVP keyGen vectors, and pure sigGen vectors (deterministic and hedged).
			#[test]
			fn acvp_vectors() {
				let v: Value = serde_json::from_str(include_str!(concat!(
					env!("CARGO_MANIFEST_DIR"),
					"/src/slh_dsa/acvp_",
					$acvp,
					".json"
				)))
				.unwrap();
				assert_eq!(v["parameterSet"], $name);
				for t in v["keyGen"].as_array().unwrap() {
					let sk = SigningKey::<Params>::slh_keygen_internal(
						&hex(&t["skSeed"]),
						&hex(&t["skPrf"]),
						&hex(&t["pkSeed"]),
					);
					assert_eq!(&sk.to_bytes()[..], &hex(&t["sk"])[..], "tcId {}", t["tcId"]);
					assert_eq!(&sk.verifying_key().to_bytes()[..], &hex(&t["pk"])[..]);
				}
				for t in v["sigGen"].as_array().unwrap() {
					let sk = SigningKey::<Params>::try_from(&hex(&t["sk"])[..]).unwrap();
					let (msg, ctx) = (hex(&t["message"]), hex(&t["context"]));
					let rnd = t.get("additionalRandomness").map(hex);
					let sig =
						sk.try_sign_with_context(&msg, &ctx, rnd.as_deref()).unwrap().to_bytes();
					assert_eq!(
						&sp_crypto_hashing::sha2_256(&sig)[..],
						&hex(&t["signatureSha256"])[..],
						"tcId {}",
						t["tcId"]
					);
					let public = Public::try_from(&sk.verifying_key().to_bytes()[..]).unwrap();
					let sig = Signature::try_from(&sig[..]).unwrap();
					assert!(verify_with_context(&sig, &msg, &ctx, &public));
				}
			}

			/// RustCrypto `slh-dsa` and `fips205` agree: same key from the same seeds, same
			/// deterministic signature, and each verifies the other's hedged signatures.
			#[test]
			fn matches_fips205() {
				use fips205::{
					traits::{KeyGen, SerDes, Signer, Verifier},
					$fips205 as other,
				};
				for i in 0u8..2 {
					let ours = Pair::from_seed(&seed(i));
					let [a, b, c] = keygen_seeds(&ours.key_seed);
					let (pk, sk) = other::KG::keygen_from_seed(&a, &b, &c);
					assert_eq!(&ours.public().0[..], &pk.clone().into_bytes()[..], "public key");

					let msg = [i; 100];
					let our_sig = ours.sign_with_rnd(&msg, CONTEXT, None).unwrap();
					let their_sig =
						sk.try_sign_with_rng(&mut rand::rngs::OsRng, &msg, CONTEXT, false).unwrap();
					assert_eq!(&our_sig.0[..], &their_sig[..], "deterministic signature");

					let their_hedged =
						sk.try_sign_with_rng(&mut rand::rngs::OsRng, &msg, CONTEXT, true).unwrap();
					assert!(verify(&Signature::from_raw(their_hedged), &msg, &ours.public()));
					let our_hedged = ours.sign(&msg);
					assert!(pk.verify(&msg, &our_hedged.0, CONTEXT));
				}
			}
		}
	};
}
