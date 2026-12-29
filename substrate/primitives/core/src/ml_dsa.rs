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

//! The code shared by the ML-DSA parameter sets ([`crate::ml_dsa65`], [`crate::ml_dsa87`]).

/// The items of an ML-DSA parameter-set module, on `libcrux-ml-dsa` (portable code).
///
/// `k` is the number of `t1` polynomials and `gamma2 = (q - 1) / gamma2_div`. `l`, `omega`,
/// `c_tilde` (bytes), `gamma1 = 2^gamma1_bits` and `w1_bits` (bits per `w1` coefficient) are the
/// other FIPS 204 parameters, used by the tests.
macro_rules! impl_ml_dsa {
	(
		name: $name:literal,
		backend: $backend:ident,
		tag: $tag:ident,
		crypto_id: $crypto_id:literal,
		hdkd: $hdkd:literal,
		vk: $vk:ident,
		sig: $sig:ident,
		sk: $sk:ident,
		public_size: $public_size:expr,
		signature_size: $signature_size:expr,
		k: $k:expr,
		rustcrypto: $rc:ty,
		l: $l:expr,
		omega: $omega:expr,
		c_tilde: $c_tilde:expr,
		gamma1_bits: $gamma1_bits:expr,
		gamma2_div: $gamma2_div:expr,
		w1_bits: $w1_bits:expr,
		acvp: $acvp:literal $(,)?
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
		use libcrux_ml_dsa::$backend as backend;

		/// An identifier used to match public keys against keys of this scheme.
		pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*$crypto_id);

		/// The byte length of an encoded public key.
		pub const PUBLIC_KEY_SERIALIZED_SIZE: usize = $public_size;

		/// The byte length of an encoded signature.
		pub const SIGNATURE_SERIALIZED_SIZE: usize = $signature_size;

		/// The FIPS 204 context string of [`TraitPair::sign`] and [`TraitPair::verify`]: empty,
		/// which every signer (HSMs and KMSs included) supports. Applications that need domain
		/// separation put it in the signed message, or use [`Pair::sign_with_context`].
		pub const CONTEXT: &[u8] = b"";

		/// Length of `rho` at the start of an encoded public key; the rest is `t1`.
		const RHO_SIZE: usize = 32;

		/// Number of `t1` polynomials.
		const K: usize = $k;

		#[doc(hidden)]
		pub struct $tag;

		#[doc = concat!("An ", $name, " public key.")]
		pub type Public = PublicBytes<PUBLIC_KEY_SERIALIZED_SIZE, $tag>;

		#[doc = concat!("An ", $name, " signature.")]
		pub type Signature = SignatureBytes<SIGNATURE_SERIALIZED_SIZE, $tag>;

		/// Proof of possession is a signature, as for ed25519.
		pub type ProofOfPossession = Signature;

		/// Verify a signature made with the empty context [`CONTEXT`]. Never panics: malformed
		/// keys or signatures return `false`.
		pub fn verify(signature: &Signature, message: &[u8], public: &Public) -> bool {
			verify_with_context(signature, message, CONTEXT, public)
		}

		/// Verify a signature made with the FIPS 204 context `ctx` (at most 255 bytes). Never
		/// panics: malformed keys or signatures, and longer contexts, return `false`.
		pub fn verify_with_context(
			signature: &Signature,
			message: &[u8],
			ctx: &[u8],
			public: &Public,
		) -> bool {
			let vk = backend::$vk::new(public.0);
			let sig = backend::$sig::new(signature.0);
			ctx.len() <= 255 && backend::verify(&vk, message, ctx, &sig).is_ok()
		}

		/// Does `public` belong to a known family of keys anyone can sign for?
		///
		/// Too few coefficients of `u = 2^d * t1 mod± q` lie outside `[-gamma2, gamma2]` (an
		/// honest key has at least 15/16 of them outside). This covers `t1 = 0`, every `t1`
		/// coefficient in `{0, 1023}` (for example a key buffer of `0xFF` bytes) and sparse
		/// `t1`. For such keys, `z = 0, h = 0` and `c_tilde = H(mu || w1Encode(0))` is a valid
		/// signature on any message.
		///
		/// FIPS 204 verification accepts these keys, so [`verify`] doesn't call this. Key
		/// generation does, and wallets importing a raw public key should. It is not a
		/// security boundary: a key whose secret is public is just as forgeable and can't be
		/// detected. It catches some wallet and serialization bugs.
		pub fn is_degenerate(public: &Public) -> bool {
			const Q: i64 = 8_380_417;
			const D: u32 = 13;
			const GAMMA2: i64 = (Q - 1) / $gamma2_div;
			let t1 = &public.0[RHO_SIZE..];
			let mut outside = 0usize;
			// `t1` is packed 10 bits per coefficient, little-endian: 4 coefficients per 5 bytes.
			for chunk in t1.chunks_exact(5) {
				let bits = chunk
					.iter()
					.enumerate()
					.fold(0u64, |acc, (i, b)| acc | (u64::from(*b) << (8 * i)));
				for j in 0..4 {
					let t = ((bits >> (10 * j)) & 0x3ff) as i64;
					let mut u = (t << D) % Q;
					if u > Q / 2 {
						u -= Q;
					}
					if u.abs() > GAMMA2 {
						outside += 1;
					}
				}
			}
			outside < K * 256 / 4
		}

		#[doc = concat!("An ", $name, " key pair.")]
		#[derive(Clone)]
		pub struct Pair {
			seed: Seed,
			public: Public,
			#[allow(dead_code)]
			secret: backend::$sk,
		}

		impl Drop for Pair {
			fn drop(&mut self) {
				use zeroize::Zeroize;
				self.secret.as_mut_slice().zeroize();
			}
		}

		impl zeroize::ZeroizeOnDrop for Pair {}

		impl TraitPair for Pair {
			type Public = Public;
			type Seed = Seed;
			type Signature = Signature;
			type ProofOfPossession = ProofOfPossession;

			/// Make a key pair from a 64-byte seed (see [`crate::pq`]). FIPS 204
			/// `ML-DSA.KeyGen_internal(ξ)` with `ξ = seed.key_seed(CRYPTO_ID)`.
			fn from_seed_slice(seed_slice: &[u8]) -> Result<Pair, SecretStringError> {
				let seed =
					Seed(seed_slice.try_into().map_err(|_| SecretStringError::InvalidSeedLength)?);
				let key_seed = seed.key_seed(CRYPTO_ID);
				let kp = backend::generate_key_pair(*key_seed);
				let public = Public::from_raw(*kp.verification_key.as_ref());
				// Honest key generation practically never produces one; this catches bugs.
				if is_degenerate(&public) {
					return Err(SecretStringError::InvalidSeed);
				}
				Ok(Pair { seed, public, secret: kp.signing_key })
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
						DeriveJunction::Hard(cc) => acc = pq::derive_hard_junction($hdkd, &acc, &cc),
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
				self.seed.clone()
			}

			/// Sign `message` with the FIPS 204 context `ctx` (at most 255 bytes). Hedged
			/// (fresh randomness from the OS RNG, the FIPS 204 default) under `std`; without
			/// an OS RNG, the deterministic variant.
			///
			/// # Panics
			///
			/// If `ctx` is longer than 255 bytes.
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Signature {
				assert!(ctx.len() <= 255, "context longer than 255 bytes");
				loop {
					let rnd = pq::signing_rnd().unwrap_or([0u8; 32]);
					if let Some(sig) = self.sign_with_rnd(message, ctx, rnd) {
						return sig;
					}
					// Probability at most 2^-256: libcrux's bounded rejection sampling gave up.
					// Without an OS RNG there is no new randomness to retry with.
					#[cfg(not(feature = "std"))]
					panic!("ML-DSA signing failed and no fresh randomness is available");
				}
			}

			/// Sign with caller-chosen randomness `rnd` (all zero: the FIPS 204 deterministic
			/// variant). `None` in the (at most 2^-256) case that signing gives up.
			///
			/// **For known-answer tests.** Signers should use fresh randomness
			/// ([`TraitPair::sign`], [`Self::sign_with_context`]).
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_rnd(&self, message: &[u8], ctx: &[u8], rnd: [u8; 32]) -> Option<Signature> {
				if ctx.len() > 255 {
					return None;
				}
				backend::sign(&self.secret, message, ctx, rnd)
					.ok()
					.map(|sig| Signature::from_raw(*sig.as_ref()))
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
			use sha3::digest::{ExtendableOutput, Update, XofReader};

			fn seed(b: u8) -> Seed {
				Seed([b; pq::SEED_LEN])
			}

			fn hex(v: &serde_json::Value) -> Vec<u8> {
				array_bytes::hex2bytes(v.as_str().unwrap()).unwrap()
			}

			/// NIST ACVP keyGen vectors, and pure external-interface sigGen vectors
			/// (deterministic and hedged).
			#[test]
			fn acvp_vectors() {
				let v: serde_json::Value = serde_json::from_str(include_str!(concat!(
					env!("CARGO_MANIFEST_DIR"),
					"/src/ml_dsa/acvp_",
					$acvp,
					".json"
				)))
				.unwrap();
				assert_eq!(v["parameterSet"], $name);
				let sha = |b: &[u8]| sp_crypto_hashing::sha2_256(b).to_vec();
				for t in v["keyGen"].as_array().unwrap() {
					let kp = backend::generate_key_pair(hex(&t["seed"]).try_into().unwrap());
					assert_eq!(sha(kp.verification_key.as_ref()), hex(&t["pkSha256"]), "tcId {}", t["tcId"]);
					assert_eq!(sha(kp.signing_key.as_ref()), hex(&t["skSha256"]), "tcId {}", t["tcId"]);
				}
				for t in v["sigGen"].as_array().unwrap() {
					let sk = backend::$sk::new(hex(&t["sk"]).try_into().unwrap());
					let (msg, ctx) = (hex(&t["message"]), hex(&t["context"]));
					let rnd = t.get("rnd").map_or([0; 32], |r| hex(r).try_into().unwrap());
					let sig = backend::sign(&sk, &msg, &ctx, rnd).unwrap();
					assert_eq!(sha(sig.as_ref()), hex(&t["signatureSha256"]), "tcId {}", t["tcId"]);
					let public = Public::try_from(&hex(&t["pk"])[..]).unwrap();
					let sig = Signature::try_from(&sig.as_ref()[..]).unwrap();
					assert!(verify_with_context(&sig, &msg, &ctx, &public));
				}
			}

			#[test]
			fn sign_verify_roundtrip() {
				let pair = Pair::from_seed(&seed(7));
				let sig = pair.sign(b"message");
				assert!(Pair::verify(&sig, b"message", &pair.public()));
				assert!(!Pair::verify(&sig, b"other", &pair.public()));
				let other = Pair::from_seed(&seed(8));
				assert!(!Pair::verify(&sig, b"message", &other.public()));
				let mut bad = sig;
				bad.0[SIGNATURE_SERIALIZED_SIZE / 2] ^= 1;
				assert!(!Pair::verify(&bad, b"message", &pair.public()));
			}

			#[test]
			fn signing_is_hedged_and_fixed_rnd_is_deterministic() {
				let pair = Pair::from_seed(&seed(7));
				let (a, b) = (pair.sign(b"m"), pair.sign(b"m"));
				assert_ne!(a, b);
				assert!(verify(&a, b"m", &pair.public()) && verify(&b, b"m", &pair.public()));
				let k1 = pair.sign_with_rnd(b"m", CONTEXT, [3; 32]).unwrap();
				assert_eq!(k1, pair.sign_with_rnd(b"m", CONTEXT, [3; 32]).unwrap());
				assert!(verify(&k1, b"m", &pair.public()));
			}

			#[test]
			fn context_separates_signatures() {
				let pair = Pair::from_seed(&seed(8));
				let sig = pair.sign_with_context(b"m", b"ctx-a");
				assert!(verify_with_context(&sig, b"m", b"ctx-a", &pair.public()));
				assert!(!verify_with_context(&sig, b"m", b"ctx-b", &pair.public()));
				assert!(!verify(&sig, b"m", &pair.public()));
				assert!(!verify_with_context(&sig, b"m", &[0u8; 256], &pair.public()));
				assert!(pair.sign_with_rnd(b"m", &[0u8; 256], [0; 32]).is_none());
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
			}

			#[test]
			fn generated_keys_are_not_degenerate() {
				for i in 0..8u8 {
					assert!(!is_degenerate(&Pair::from_seed(&seed(i)).public()));
				}
			}

			fn shake256(parts: &[&[u8]], out: &mut [u8]) {
				let mut h = sha3::Shake256::default();
				for p in parts {
					h.update(p);
				}
				h.finalize_xof().read(out);
			}

			/// Pack 10-bit `t1` coefficients (FIPS 204 `SimpleBitPack`, little-endian).
			fn pack_t1(coeffs: &[u16]) -> Vec<u8> {
				coeffs
					.chunks_exact(4)
					.flat_map(|c| {
						let bits = c
							.iter()
							.enumerate()
							.fold(0u64, |acc, (j, v)| acc | (u64::from(*v) << (10 * j)));
						bits.to_le_bytes()[..5].to_vec()
					})
					.collect()
			}

			fn key_with_t1(coeffs: &[u16]) -> Public {
				let mut raw = [0u8; PUBLIC_KEY_SERIALIZED_SIZE];
				raw[..RHO_SIZE].copy_from_slice(&[0xAB; RHO_SIZE]);
				raw[RHO_SIZE..].copy_from_slice(&pack_t1(coeffs));
				Public::from_raw(raw)
			}

			/// `z = 0`, `h = 0`, so `w1' = HighBits(-c * 2^d * t1)`, which is 0 when `t1` is
			/// degenerate. The forger only needs `c_tilde = H(mu || w1Encode(0))`.
			fn forge(public: &Public, message: &[u8]) -> Signature {
				let mut tr = [0u8; 64];
				shake256(&[&public.0[..]], &mut tr);
				let mut mu = [0u8; 64];
				shake256(&[&tr, &[0u8, 0u8], message], &mut mu);
				let w1_zero = [0u8; K * 256 * $w1_bits / 8];
				let mut c_tilde = [0u8; $c_tilde];
				shake256(&[&mu, &w1_zero], &mut c_tilde);
				let mut sig = Vec::with_capacity(SIGNATURE_SERIALIZED_SIZE);
				sig.extend_from_slice(&c_tilde);
				// z = 0: each coefficient packs as gamma1 - 0 = 2^gamma1_bits in gamma1_bits + 1
				// bits, little-endian.
				let width = $gamma1_bits + 1;
				let mut z = alloc::vec![0u8; $l * 256 * width / 8];
				for i in 0..($l * 256) {
					let bit = i * width + $gamma1_bits;
					z[bit / 8] |= 1 << (bit % 8);
				}
				sig.extend_from_slice(&z);
				// h = 0: omega + k zero bytes.
				sig.resize(sig.len() + $omega + K, 0);
				Signature::try_from(&sig[..]).expect("forged signature has the right length")
			}

			/// Every degenerate family is forgeable without a secret, and `is_degenerate`
			/// flags it. Verification itself accepts the forgeries (FIPS 204 behaviour).
			#[test]
			fn degenerate_keys_are_forgeable_and_detected() {
				let n = K * 256;
				let mut mixed = alloc::vec![0u16; n];
				let mut sparse = alloc::vec![0u16; n];
				for i in 0..n {
					if sp_crypto_hashing::blake2_256(&(i as u32).to_le_bytes())[0] & 1 == 1 {
						mixed[i] = 1023;
					}
				}
				// Each nonzero `t1` coefficient adds at most `2^d + 1` to a coefficient of
				// `c * 2^d * t1`; the forgery needs the sum within `gamma2`.
				let sparse_count = core::cmp::min(31, ((8_380_416 / $gamma2_div) / 8193) as usize);
				for i in 0..sparse_count {
					sparse[i * 7] = if i % 2 == 0 { 1 } else { 1022 };
				}
				for (name, public) in [
					("t1 = 0", key_with_t1(&alloc::vec![0u16; n])),
					("t1 all 1023", key_with_t1(&alloc::vec![1023u16; n])),
					("t1 in {0, 1023}", key_with_t1(&mixed)),
					("sparse t1 in {1, 1022}", key_with_t1(&sparse)),
				] {
					assert!(is_degenerate(&public), "{name}: not detected");
					let sig = forge(&public, b"forged");
					assert!(verify(&sig, b"forged", &public), "{name}: forgery should verify");
					assert!(!verify(&sig, b"other", &public), "{name}: forgery is message-bound");
				}
				let honest = Pair::from_seed(&seed(7)).public();
				assert!(!is_degenerate(&honest));
				assert!(!verify(&forge(&honest, b"forged"), b"forged", &honest));
			}

			/// libcrux and RustCrypto `ml-dsa` agree: same key from the same `ξ`, same
			/// deterministic signature, and each verifies the other's hedged signatures.
			#[test]
			fn matches_rustcrypto_ml_dsa() {
				use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, VerifyingKey};
				for i in 0u8..4 {
					let ours = Pair::from_seed(&seed(i));
					let xi = ours.seed.key_seed(CRYPTO_ID);
					let theirs = ExpandedSigningKey::<$rc>::from_seed(&(*xi).into());
					let their_pk = theirs.verifying_key().encode();
					assert_eq!(&ours.public().0[..], their_pk.as_slice(), "public key");

					let msg = [i; 100];
					let our_sig = ours.sign_with_rnd(&msg, CONTEXT, [0u8; 32]).unwrap();
					let their_sig = theirs.sign_deterministic(&msg, CONTEXT).unwrap().encode();
					assert_eq!(&our_sig.0[..], their_sig.as_slice(), "deterministic signature");

					let vk = VerifyingKey::<$rc>::decode(
						&EncodedVerifyingKey::<$rc>::try_from(&their_pk[..]).unwrap(),
					);
					let their_hedged =
						theirs.sign_internal(&[&[0u8, 0u8], &msg], &[0x5a; 32].into()).encode();
					assert!(verify(
						&Signature::try_from(their_hedged.as_slice()).unwrap(),
						&msg,
						&ours.public()
					));
					let our_hedged = ours.sign(&msg);
					let decoded = ml_dsa::Signature::<$rc>::try_from(&our_hedged.0[..]).unwrap();
					assert!(vk.verify_with_context(&msg, CONTEXT, &decoded));
				}
			}
		}
	};
}
