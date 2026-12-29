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
//! The code shared by the FN-DSA parameter sets ([`crate::fn_dsa512`], [`crate::fn_dsa1024`]).

/// The items of an FN-DSA parameter-set module, on the `fn-dsa` crates. Signatures use the
/// fixed-size padded format only.
macro_rules! impl_fn_dsa {
	(
		name: $name:literal,
		logn: $logn:ident,
		kgen: $kgen:ident,
		sk: $sk:ident,
		vk: $vk:ident,
		tag: $tag:ident,
		crypto_id: $crypto_id:literal,
		hdkd: $hdkd:literal,
		keygen_domain: $keygen_domain:literal,
		sign_domain: $sign_domain:literal,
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
		use codec::Encode;
		use fn_dsa_comm::{DomainContext, HASH_ID_RAW};
		use fn_dsa_kgen::{$kgen as KeyGen, KeyPairGenerator};
		#[cfg(all(feature = "full_crypto", not(target_env = "polkavm")))]
		use fn_dsa_sign::{$sk as SignKey, SigningKey};
		use fn_dsa_vrfy::{$vk as VrfyKey, VerifyingKey};
		use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

		/// An identifier used to match public keys against keys of this scheme.
		pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*$crypto_id);

		/// `log2` of the ring degree.
		const LOGN: u32 = fn_dsa_comm::$logn;

		/// The ring degree.
		const N: usize = 1 << LOGN;

		/// The byte length of an encoded public key.
		pub const PUBLIC_KEY_SERIALIZED_SIZE: usize = fn_dsa_comm::vrfy_key_size(LOGN);

		/// The byte length of an encoded signature, in the padded format (the only one supported):
		/// the compressed encoding followed by zero bytes up to this fixed length.
		pub const SIGNATURE_SERIALIZED_SIZE: usize = fn_dsa_comm::signature_size(LOGN);

		/// The byte length of an encoded signing key.
		const SECRET_KEY_SERIALIZED_SIZE: usize = fn_dsa_comm::sign_key_size(LOGN);

		const _: () = assert!(
			PUBLIC_KEY_SERIALIZED_SIZE == $public_size &&
				SIGNATURE_SERIALIZED_SIZE == $signature_size
		);

		/// The domain context of [`TraitPair::sign`] and [`TraitPair::verify`]: empty.
		pub const CONTEXT: &[u8] = b"";

		#[doc(hidden)]
		pub struct $tag;

		#[doc = concat!("An ", $name, " public key.")]
		pub type Public = PublicBytes<PUBLIC_KEY_SERIALIZED_SIZE, $tag>;

		/// A signature in the padded format: always [`SIGNATURE_SERIALIZED_SIZE`] bytes.
		pub type Signature = SignatureBytes<SIGNATURE_SERIALIZED_SIZE, $tag>;

		/// Proof of possession is a signature, as for ed25519.
		pub type ProofOfPossession = Signature;

		/// Verify a signature made with the empty context [`CONTEXT`]. Never panics.
		pub fn verify(signature: &Signature, message: &[u8], public: &Public) -> bool {
			verify_with_context(signature, message, CONTEXT, public)
		}

		/// Verify a signature made with the domain context `ctx` (at most 255 bytes). Never panics:
		/// malformed keys or signatures, and longer contexts, return `false`.
		pub fn verify_with_context(
			signature: &Signature,
			message: &[u8],
			ctx: &[u8],
			public: &Public,
		) -> bool {
			if ctx.len() > 255 {
				return false;
			}
			match VrfyKey::decode(&public.0) {
				Some(vk) => vk.verify(&signature.0, &DomainContext(ctx), &HASH_ID_RAW, message),
				None => false,
			}
		}

		/// The `N` coefficients of an encoded public key: header byte `LOGN`, then 14-bit values,
		/// most significant bit first.
		fn public_coefficients(public: &Public) -> [u16; N] {
			let mut out = [0u16; N];
			let (mut acc, mut bits, mut i) = (0u32, 0u32, 0usize);
			for b in &public.0[1..] {
				acc = (acc << 8) | u32::from(*b);
				bits += 8;
				if bits >= 14 {
					bits -= 14;
					if i < out.len() {
						out[i] = ((acc >> bits) & 0x3fff) as u16;
						i += 1;
					}
				}
			}
			out
		}

		/// Does `public` have a constant `h` (all values equal, or all but the first zero, which
		/// covers a constant polynomial in either NTT or coefficient form)? Anyone can sign for
		/// such a key.
		///
		/// Not a complete test (none exists) and not a security boundary; see
		/// the ML-DSA modules' `is_degenerate`. Key generation calls it, verification doesn't.
		pub fn is_degenerate(public: &Public) -> bool {
			let h = public_coefficients(public);
			h.iter().all(|c| *c == h[0]) || h[1..].iter().all(|c| *c == 0)
		}

		#[doc = concat!("An ", $name, " key pair.")]
		#[derive(Clone)]
		pub struct Pair {
			seed: Seed,
			#[allow(dead_code)]
			key_seed: [u8; 32],
			public: Public,
			#[allow(dead_code)]
			secret: [u8; SECRET_KEY_SERIALIZED_SIZE],
		}

		impl Drop for Pair {
			fn drop(&mut self) {
				use zeroize::Zeroize;
				self.key_seed.zeroize();
				self.secret.zeroize();
			}
		}

		impl zeroize::ZeroizeOnDrop for Pair {}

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
				let key_seed = seed.key_seed(CRYPTO_ID);
				let rng_seed = zeroize::Zeroizing::new(
					($keygen_domain, &*key_seed).using_encoded(sp_crypto_hashing::blake2_256),
				);
				let mut rng = ChaCha20Rng::from_seed(*rng_seed);
				let mut secret = zeroize::Zeroizing::new([0u8; SECRET_KEY_SERIALIZED_SIZE]);
				let mut pk = [0u8; PUBLIC_KEY_SERIALIZED_SIZE];
				KeyGen::default().keygen(LOGN, &mut rng, &mut *secret, &mut pk);
				let public = Public::from_raw(pk);
				if is_degenerate(&public) {
					return Err(SecretStringError::InvalidSeed);
				}
				Ok(Pair { seed, key_seed: *key_seed, public, secret: *secret })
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

			/// Sign a message with the empty context [`CONTEXT`] (randomized).
			///
			/// # Panics
			///
			/// On PolkaVM, which has no FN-DSA signing.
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

			/// Sign `message` with the domain context `ctx` (at most 255 bytes), with fresh
			/// randomness from the OS RNG under `std`, else randomness derived from the key seed,
			/// context and message.
			///
			/// # Panics
			///
			/// If `ctx` is longer than 255 bytes, and on PolkaVM (no FN-DSA signing there).
			#[cfg(feature = "full_crypto")]
			pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Signature {
				assert!(ctx.len() <= 255, "context longer than 255 bytes");
				let rnd = pq::signing_rnd().unwrap_or_else(|| {
					($sign_domain, &self.key_seed, ctx, message)
						.using_encoded(sp_crypto_hashing::blake2_256)
				});
				self.sign_with_rnd(message, ctx, rnd)
					.expect("FN-DSA signing is available")
			}

			/// Sign with the randomness stream `ChaCha20(rnd)`. `None` on PolkaVM (no FN-DSA
			/// signing), for a context longer than 255 bytes, or if the key fails to decode.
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
				#[cfg(not(target_env = "polkavm"))]
				{
					if ctx.len() > 255 {
						return None;
					}
					let mut sk = SignKey::decode(&self.secret)?;
					let mut sig = [0u8; SIGNATURE_SERIALIZED_SIZE];
					sk.sign(
						&mut ChaCha20Rng::from_seed(rnd),
						&DomainContext(ctx),
						&HASH_ID_RAW,
						message,
						&mut sig,
					)?;
					Some(Signature::from_raw(sig))
				}
				#[cfg(target_env = "polkavm")]
				{
					let _ = (message, ctx, rnd);
					None
				}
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
			fn sign_verify_roundtrip() {
				let pair = Pair::from_seed(&seed(5));
				let sig = pair.sign(b"message");
				assert!(Pair::verify(&sig, b"message", &pair.public()));
				assert!(!Pair::verify(&sig, b"other", &pair.public()));
				assert_ne!(sig, pair.sign(b"message"), "randomized");
				let k = pair.sign_with_rnd(b"m", CONTEXT, [1; 32]).unwrap();
				assert_eq!(k, pair.sign_with_rnd(b"m", CONTEXT, [1; 32]).unwrap());
				let ctx = pair.sign_with_context(b"m", b"ctx");
				assert!(verify_with_context(&ctx, b"m", b"ctx", &pair.public()));
				assert!(!verify(&ctx, b"m", &pair.public()));
			}

			/// Signatures are in the padded format: the padding must be zero bytes.
			#[test]
			fn signatures_are_padded() {
				let pair = Pair::from_seed(&seed(5));
				// Find a signature that ends in padding (most do).
				let (msg, sig) = (0u32..64)
					.map(|i| {
						let msg = i.to_le_bytes();
						(msg, pair.sign_with_rnd(&msg, CONTEXT, [i as u8; 32]).unwrap())
					})
					.find(|(_, sig)| sig.0[SIGNATURE_SERIALIZED_SIZE - 1] == 0)
					.expect("a padded signature");
				assert_eq!(sig.0.len(), SIGNATURE_SERIALIZED_SIZE);
				assert!(verify(&sig, &msg, &pair.public()));
				let mut bad = sig;
				bad.0[SIGNATURE_SERIALIZED_SIZE - 1] = 1;
				assert!(!verify(&bad, &msg, &pair.public()), "nonzero padding is rejected");
			}

			/// Signatures from `fn-dsa`'s own verifier and ours agree.
			#[test]
			fn interoperates_with_fn_dsa() {
				let pair = Pair::from_seed(&seed(5));
				let ours = pair.sign(b"msg");
				let vk = VrfyKey::decode(pair.public().as_ref()).unwrap();
				assert!(vk.verify(ours.as_ref(), &DomainContext(CONTEXT), &HASH_ID_RAW, b"msg"));
				let mut bad = pair.public();
				bad.0[0] = if LOGN == 9 { 0x0a } else { 0x09 }; // another degree
				assert!(!verify(&ours, b"msg", &bad));
			}

			#[test]
			fn seeds_and_derivation() {
				let mut s = seed(5);
				s.0[63] ^= 1;
				assert_ne!(Pair::from_seed(&s).public(), Pair::from_seed(&seed(5)).public());
				let (p, phrase_seed) = Pair::from_phrase(DEV_PHRASE, None).unwrap();
				assert_eq!(Pair::from_seed(&phrase_seed).public(), p.public());
				assert!(Pair::from_string("//Alice/soft", None).is_err());
			}

			/// Encode `N` 14-bit values as a public key (header `LOGN`, MSB first).
			fn encode_public(h: &[u16; N]) -> Public {
				let mut raw = [0u8; PUBLIC_KEY_SERIALIZED_SIZE];
				raw[0] = LOGN as u8;
				let (mut acc, mut bits, mut o) = (0u32, 0u32, 1usize);
				for v in h {
					acc = (acc << 14) | u32::from(*v);
					bits += 14;
					while bits >= 8 {
						bits -= 8;
						raw[o] = (acc >> bits) as u8;
						o += 1;
					}
				}
				Public::from_raw(raw)
			}

			#[test]
			fn constant_h_keys_are_detected() {
				let pair = Pair::from_seed(&seed(5));
				assert_eq!(encode_public(&public_coefficients(&pair.public())), pair.public());
				assert!(!is_degenerate(&pair.public()));
				for lambda in [5000u16, 7000, 9999, 12000] {
					assert!(is_degenerate(&encode_public(&[lambda; N])));
					let mut coeff = [0u16; N];
					coeff[0] = lambda;
					assert!(is_degenerate(&encode_public(&coeff)));
				}
			}
		}
	};
}
