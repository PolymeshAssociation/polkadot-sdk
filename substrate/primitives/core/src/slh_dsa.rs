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

/// The items of an SLH-DSA parameter-set module, on the RustCrypto `slh-dsa` crate.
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
		use alloc::vec::Vec;
		use slh_dsa::{$params as Params, SigningKey, VerifyingKey};

		/// An identifier used to match public keys against keys of this scheme.
		pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*$crypto_id);

		/// The security parameter `n`: the byte length of the hash outputs and of each of the
		/// three key-generation seeds (`SK.seed`, `SK.prf`, `PK.seed`).
		const N: usize = $n;

		/// The byte length of an encoded public key: `PK.seed || PK.root`.
		pub const PUBLIC_KEY_SERIALIZED_SIZE: usize = $public_size;

		/// The byte length of an encoded signature.
		pub const SIGNATURE_SERIALIZED_SIZE: usize = $signature_size;

		const _: () = assert!(PUBLIC_KEY_SERIALIZED_SIZE == 2 * N);

		/// The FIPS 205 context of [`TraitPair::sign`] and [`TraitPair::verify`]: empty.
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
		/// panics: malformed keys or signatures, and longer contexts, return `false`.
		pub fn verify_with_context(
			signature: &Signature,
			message: &[u8],
			ctx: &[u8],
			public: &Public,
		) -> bool {
			let Ok(vk) = VerifyingKey::<Params>::try_from(&public.0[..]) else { return false };
			let Ok(sig) = slh_dsa::Signature::<Params>::try_from(&signature.0[..]) else {
				return false;
			};
			vk.try_verify_with_context(message, ctx, &sig).is_ok()
		}

		/// Always `false`: SLH-DSA has no known family of public keys that anyone can sign for
		/// (its security rests only on the hash function). The ML-DSA and FN-DSA modules have
		/// such a check; this one keeps the interface the same.
		pub fn is_degenerate(_public: &Public) -> bool {
			false
		}

		/// The FIPS 205 key-generation seeds `SK.seed || SK.prf || PK.seed` (`3 * N` bytes, at
		/// the start of the result) for the key-generation seed `key_seed`: the concatenation of
		/// `blake2_512(keygen_domain || key_seed || i)` for `i = 0, 1` (one byte).
		fn keygen_seeds(key_seed: &[u8; 32]) -> zeroize::Zeroizing<[u8; 128]> {
			let mut out = zeroize::Zeroizing::new([0u8; 128]);
			let mut data = zeroize::Zeroizing::new([0u8; $keygen_domain.len() + 32 + 1]);
			data[..$keygen_domain.len()].copy_from_slice($keygen_domain);
			data[$keygen_domain.len()..$keygen_domain.len() + 32].copy_from_slice(key_seed);
			for (i, chunk) in out.chunks_mut(64).enumerate() {
				data[$keygen_domain.len() + 32] = i as u8;
				chunk.copy_from_slice(&sp_crypto_hashing::blake2_512(&data[..]));
			}
			out
		}

		#[doc = concat!("An ", $name, " key pair.")]
		#[derive(Clone)]
		pub struct Pair {
			seed: Seed,
			public: Public,
			#[allow(dead_code)]
			secret: SigningKey<Params>,
		}

		impl zeroize::ZeroizeOnDrop for Pair {}

		impl TraitPair for Pair {
			type Public = Public;
			type Seed = Seed;
			type Signature = Signature;
			type ProofOfPossession = ProofOfPossession;

			/// Make a key pair from a 64-byte seed (see [`crate::pq`]), with FIPS 205
			/// `slh_keygen_internal`.
			fn from_seed_slice(seed_slice: &[u8]) -> Result<Pair, SecretStringError> {
				let seed = Seed(
					seed_slice
						.try_into()
						.map_err(|_| SecretStringError::InvalidSeedLength)?,
				);
				let seeds = keygen_seeds(&seed.key_seed(CRYPTO_ID));
				let secret = SigningKey::<Params>::slh_keygen_internal(
					&seeds[..N],
					&seeds[N..2 * N],
					&seeds[2 * N..3 * N],
				);
				let vk: &VerifyingKey<Params> = secret.as_ref();
				let public = Public::try_from(&vk.to_bytes()[..])
					.map_err(|_| SecretStringError::InvalidSeed)?;
				Ok(Pair { seed, public, secret })
			}

			/// Derive a child key from a series of given junctions. Hard junctions only.
			fn derive<Iter: Iterator<Item = DeriveJunction>>(
				&self,
				path: Iter,
				_seed: Option<Seed>,
			) -> Result<(Pair, Option<Seed>), DeriveError> {
				let mut acc = self.seed.clone();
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

			/// Sign a message with the empty context [`CONTEXT`] (hedged under `std`).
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
				self.seed.clone()
			}

			/// Sign `message` with the FIPS 205 context `ctx` (at most 255 bytes). Hedged (fresh
			/// randomness from the OS RNG) under `std`; without an OS RNG, the FIPS 205
			/// deterministic variant.
			///
			/// # Panics
			///
			/// If `ctx` is longer than 255 bytes.
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Signature {
				assert!(ctx.len() <= 255, "context longer than 255 bytes");
				let rnd = pq::signing_rnd();
				self.sign_internal(message, ctx, rnd.as_ref().map(|r| &r[..N]))
					.expect("the context is at most 255 bytes")
			}

			/// Sign with caller-chosen randomness: the first `N` bytes of `rnd` are FIPS 205
			/// `opt_rand`. `None` for a context longer than 255 bytes.
			///
			/// **For known-answer tests.** Signers should use fresh randomness
			/// ([`TraitPair::sign`], [`Self::sign_with_context`]).
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_rnd(
				&self,
				message: &[u8],
				ctx: &[u8],
				rnd: [u8; 32],
			) -> Option<Signature> {
				self.sign_internal(message, ctx, Some(&rnd[..N]))
			}

			/// Sign with the FIPS 205 deterministic variant (`opt_rand = PK.seed`). `None` for a
			/// context longer than 255 bytes.
			#[cfg(feature = "full_crypto")]
			pub fn sign_deterministic(&self, message: &[u8], ctx: &[u8]) -> Option<Signature> {
				self.sign_internal(message, ctx, None)
			}

			#[cfg(feature = "full_crypto")]
			fn sign_internal(
				&self,
				message: &[u8],
				ctx: &[u8],
				opt_rand: Option<&[u8]>,
			) -> Option<Signature> {
				let sig = self.secret.try_sign_with_context(message, ctx, opt_rand).ok()?;
				Signature::try_from(&sig.to_bytes()[..]).ok()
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

			fn seed(b: u8) -> Seed {
				Seed([b; pq::SEED_LEN])
			}

			#[test]
			fn sizes_match_the_parameter_set() {
				let pair = Pair::from_seed(&seed(5));
				let vk: &VerifyingKey<Params> = pair.secret.as_ref();
				assert_eq!(vk.to_bytes().len(), PUBLIC_KEY_SERIALIZED_SIZE);
				let sig = pair.secret.try_sign_with_context(b"m", CONTEXT, None).unwrap();
				assert_eq!(sig.to_bytes().len(), SIGNATURE_SERIALIZED_SIZE);
			}

			#[test]
			fn sign_verify_roundtrip() {
				let pair = Pair::from_seed(&seed(5));
				let sig = pair.sign(b"message");
				assert!(Pair::verify(&sig, b"message", &pair.public()));
				assert!(!Pair::verify(&sig, b"other", &pair.public()));
				assert_ne!(sig, pair.sign(b"message"), "hedged");
				let mut bad = sig;
				bad.0[SIGNATURE_SERIALIZED_SIZE - 1] ^= 1;
				assert!(!verify(&bad, b"message", &pair.public()));
				let other = Pair::from_seed(&seed(6)).public();
				assert!(!verify(&sig, b"message", &other));
			}

			#[test]
			fn fixed_randomness_and_deterministic_signing() {
				let pair = Pair::from_seed(&seed(7));
				let k = pair.sign_with_rnd(b"m", CONTEXT, [3; 32]).unwrap();
				assert_eq!(k, pair.sign_with_rnd(b"m", CONTEXT, [3; 32]).unwrap());
				assert!(verify(&k, b"m", &pair.public()));
				let d = pair.sign_deterministic(b"m", CONTEXT).unwrap();
				assert_eq!(d, pair.sign_deterministic(b"m", CONTEXT).unwrap());
				assert!(verify(&d, b"m", &pair.public()));
				// The deterministic variant randomizes with `PK.seed` (the key's first `N` bytes).
				let mut pk_seed = [0u8; 32];
				pk_seed[..N].copy_from_slice(&pair.public().0[..N]);
				assert_eq!(d, pair.sign_with_rnd(b"m", CONTEXT, pk_seed).unwrap());
			}

			#[test]
			fn context_separates_signatures() {
				let pair = Pair::from_seed(&seed(5));
				let sig = pair.sign_with_context(b"m", b"ctx");
				assert!(verify_with_context(&sig, b"m", b"ctx", &pair.public()));
				assert!(!verify(&sig, b"m", &pair.public()));
				assert!(!verify_with_context(&sig, b"m", &[0u8; 256], &pair.public()));
				assert!(pair.sign_with_rnd(b"m", &[0u8; 256], [0; 32]).is_none());
			}

			/// Our keys and signatures are the `slh-dsa` crate's, and its own API agrees.
			#[test]
			fn interoperates_with_slh_dsa() {
				let pair = Pair::from_seed(&seed(5));
				let seeds = keygen_seeds(&seed(5).key_seed(CRYPTO_ID));
				let sk = SigningKey::<Params>::slh_keygen_internal(
					&seeds[..N],
					&seeds[N..2 * N],
					&seeds[2 * N..3 * N],
				);
				let vk: &VerifyingKey<Params> = sk.as_ref();
				assert_eq!(&vk.to_bytes()[..], &pair.public().0[..]);
				let ours = pair.sign(b"msg");
				let sig = slh_dsa::Signature::<Params>::try_from(&ours.0[..]).unwrap();
				assert!(vk.try_verify_with_context(b"msg", CONTEXT, &sig).is_ok());
				let theirs = sk.try_sign_with_context(b"msg", CONTEXT, None).unwrap();
				let theirs = Signature::try_from(&theirs.to_bytes()[..]).unwrap();
				assert!(verify(&theirs, b"msg", &pair.public()));
				assert!(!is_degenerate(&pair.public()));
			}

			#[test]
			fn seeds_and_derivation() {
				let mut s = seed(5);
				s.0[63] ^= 1;
				assert_ne!(Pair::from_seed(&s).public(), Pair::from_seed(&seed(5)).public());
				let (p, phrase_seed) = Pair::from_phrase(DEV_PHRASE, None).unwrap();
				assert_eq!(Pair::from_seed(&phrase_seed).public(), p.public());
				assert!(Pair::from_string("//Alice/soft", None).is_err());
				let alice = Pair::from_string("//Alice", None).unwrap();
				assert_ne!(alice.public(), p.public());
				assert_eq!(alice.public(), Pair::from_string("//Alice", None).unwrap().public());
			}

			fn hex(v: &serde_json::Value) -> Vec<u8> {
				array_bytes::hex2bytes(v.as_str().unwrap()).unwrap()
			}

			#[test]
			fn rejects_modified_signatures_and_keys() {
				let pair = Pair::from_seed(&seed(9));
				let sig = pair.sign_deterministic(b"m", CONTEXT).unwrap();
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
				assert!(Pair::from_seed_slice(&[7u8; 32]).is_err());
			}

			/// NIST ACVP keyGen vectors, and pure sigGen vectors (deterministic and hedged).
			#[test]
			fn acvp_vectors() {
				let v: serde_json::Value = serde_json::from_str(include_str!(concat!(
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
					let vk: &VerifyingKey<Params> = sk.as_ref();
					assert_eq!(&vk.to_bytes()[..], &hex(&t["pk"])[..]);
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
					let vk: &VerifyingKey<Params> = sk.as_ref();
					let public = Public::try_from(&vk.to_bytes()[..]).unwrap();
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
					let seeds = keygen_seeds(&seed(i).key_seed(CRYPTO_ID));
					let part =
						|i: usize| -> [u8; N] { seeds[i * N..(i + 1) * N].try_into().unwrap() };
					let (pk, sk) = other::KG::keygen_from_seed(&part(0), &part(1), &part(2));
					assert_eq!(&ours.public().0[..], &pk.clone().into_bytes()[..], "public key");

					let msg = [i; 100];
					let our_sig = ours.sign_deterministic(&msg, CONTEXT).unwrap();
					let their_sig = sk
						.try_sign_with_rng(&mut rand::rngs::OsRng, &msg, CONTEXT, false)
						.unwrap();
					assert_eq!(&our_sig.0[..], &their_sig[..], "deterministic signature");

					let their_hedged = sk
						.try_sign_with_rng(&mut rand::rngs::OsRng, &msg, CONTEXT, true)
						.unwrap();
					assert!(verify(&Signature::from_raw(their_hedged), &msg, &ours.public()));
					let our_hedged = ours.sign(&msg);
					assert!(pk.verify(&msg, &our_hedged.0, CONTEXT));
				}
			}
		}
	};
}
