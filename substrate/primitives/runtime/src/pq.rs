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

//! Post-quantum (PQ) account signatures: [`PqMultiSignature`] and [`PqMultiSigner`].
//!
//! They extend [`MultiSignature`] / [`MultiSigner`] (same encoding for the classical variants,
//! codec indices 0-3) with one variant per enabled post-quantum scheme (codec indices 200+) and
//! 2-of-2 hybrid keys (index 210). Each scheme has its own Cargo feature (`ml-dsa-44`,
//! `ml-dsa-65`, `ml-dsa-87`, `fn-dsa-512`, `fn-dsa-1024`); `pq-recommended` enables ML-DSA-65
//! and ML-DSA-87, `pq-extended` all of them. A variant's codec index doesn't depend on which
//! schemes are enabled.
//!
//! # Accounts
//!
//! - A **native** PQ account's id is [`pq_account_id`]: a hash of the scheme and the public key,
//!   with [`PQ_MARKER`] in bytes 16..24. A classical signature is never accepted for a marked id:
//!   an ed25519/sr25519 account id *is* the public key, so without the marker someone able to break
//!   the curve could sign for a PQ account whose id decodes as a curve point.
//! - An **upgraded** classical account keeps its id and registers a key on chain (in
//!   `frame-system`): a single PQ key, or a [`HybridKey`] whose classical half is the account's own
//!   key. Once a key is registered, classical signatures for the account are rejected. There are no
//!   native hybrid accounts.
//!
//! # Key lookup
//!
//! A PQ signature may leave out the signer's public key (up to 2592 bytes). Verification then
//! takes the key from the account-key registry, through
//! [`Verify::verify_with_account_keys`] (called by `Checkable` with the chain's
//! [`Lookup::account_key`](crate::traits::Lookup::account_key)). An upgraded account's key always
//! comes from the registry. Plain [`Verify::verify`] has no registry: it accepts classical
//! signatures for unmarked ids and PQ signatures that include their key for native ids.
//!
//! # Signed message
//!
//! A PQ signature (single-key, or the PQ half of a hybrid) signs [`pq_signed_message`]: a domain
//! string, the signer's account id, whether the signature includes its key, a hash of the key,
//! then the payload. So it is bound to one account and one key, and nobody can add or strip an
//! included key. The FIPS 204/206 context is empty, which every signer (HSMs and KMSs
//! included) supports. The classical half of a hybrid signs the plain payload, so existing
//! hardware wallets can produce it.

use crate::{
	traits::{IdentifyAccount, Lazy, Verify},
	AccountId32, MultiSignature, MultiSigner,
};
use alloc::{boxed::Box, vec::Vec};
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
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
use sp_core::{ecdsa, ed25519, sr25519};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[cfg(not(any(
	feature = "ml-dsa-44",
	feature = "ml-dsa-65",
	feature = "ml-dsa-87",
	feature = "fn-dsa-512",
	feature = "fn-dsa-1024"
)))]
compile_error!(
	"the `pq` feature needs a scheme feature: `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, \
	 `fn-dsa-512`, `fn-dsa-1024`, `pq-recommended` or `pq-extended`"
);

/// Domain string of single-key PQ signatures ([`pq_signed_message`]).
pub const PQ_TX_DOMAIN: &[u8] = b"substrate:pq-tx:";

/// Domain string of the PQ half of a hybrid signature ([`pq_signed_message`]).
pub const HYBRID_TX_DOMAIN: &[u8] = b"substrate:hybrid-tx:";

/// Domain string of the proof of possession that registers a key for an existing classical
/// account ([`PqMultiSigner::upgrade_message`]).
pub const UPGRADE_DOMAIN: &[u8] = b"substrate:pq-key-upgrade:";

/// Domain string of native PQ account ids ([`pq_account_id`]).
pub const PQ_ACCOUNT_ID_DOMAIN: &[u8] = b"substrate:pq-account";

/// The marker in bytes 16..24 of every native PQ account id:
/// `blake2_256("substrate:pq-account-marker")[0..8]`.
///
/// In the middle of the id, so it doesn't shorten what wallets show of an address (its start and
/// end). Not `0xEE` bytes, so no Ethereum-derived id (`H160 || [0xEE; 12]`) carries it.
pub const PQ_MARKER: [u8; 8] = [0x9f, 0xb3, 0x20, 0x21, 0x6d, 0x81, 0xbe, 0x78];

/// The bytes of an account id that hold [`PQ_MARKER`].
pub const PQ_MARKER_RANGE: core::ops::Range<usize> = 16..24;

/// The codec index of the hybrid variants of [`PqMultiSigner`] and [`PqMultiSignature`].
pub const HYBRID_INDEX: u8 = 210;

/// Does `account` carry [`PQ_MARKER`] (a native PQ account)? Then no classical signature is
/// accepted for it.
pub fn is_pq_account_id(account: &AccountId32) -> bool {
	let bytes: &[u8] = account.as_ref();
	bytes[PQ_MARKER_RANGE] == PQ_MARKER
}

/// Is `account` derived from an Ethereum address (`H160 || [0xEE; 12]`, as for
/// [`MultiSigner::Eth`])? Such accounts also sign Ethereum transactions, which never check the
/// account-key registry, so they can't be upgraded.
pub fn is_eth_derived_account_id(account: &AccountId32) -> bool {
	let bytes: &[u8] = account.as_ref();
	bytes[20..].iter().all(|b| *b == 0xEE)
}

/// The account id of a native PQ account: `h = blake2_256(PQ_ACCOUNT_ID_DOMAIN || tag ||
/// public)`, then `h[16..24]` is replaced by [`PQ_MARKER`] and the top bit of `h[31]` is set.
///
/// - `tag` (the scheme's codec index) keeps keys of different schemes from sharing an id.
/// - The top bit of byte 31 is clear in every canonical Ristretto encoding, so no sr25519 public
///   key equals a marked id.
/// - About 191 hash bits remain.
pub fn pq_account_id(tag: u8, public: &[u8]) -> AccountId32 {
	let mut data = Vec::with_capacity(PQ_ACCOUNT_ID_DOMAIN.len() + 1 + public.len());
	data.extend_from_slice(PQ_ACCOUNT_ID_DOMAIN);
	data.push(tag);
	data.extend_from_slice(public);
	let mut id = sp_io::hashing::blake2_256(&data);
	id[PQ_MARKER_RANGE].copy_from_slice(&PQ_MARKER);
	id[31] |= 0x80;
	id.into()
}

/// The message a PQ signature signs:
///
/// ```text
/// domain || account_id (32) || key_included (1: 0 or 1) || key_hash (32) || payload
/// ```
///
/// - `domain` is [`PQ_TX_DOMAIN`] (single-key signatures) or [`HYBRID_TX_DOMAIN`] (the PQ half of a
///   hybrid), so one never verifies as the other.
/// - The account id binds the signature to one account: an upgraded account's PQ key may also have
///   a native account of its own.
/// - `key_included` says whether the signature carries its public key, so nobody can strip the key
///   from, or add it to, a signed transaction.
/// - `key_hash` is [`PqMultiSigner::key_hash`] of the signing key (for a hybrid the whole
///   [`HybridKey`], so the PQ half also commits to the classical key).
/// - `payload` is what Substrate signs (call, extensions and implicit data, blake2-256 hashed when
///   longer than 256 bytes), or an off-chain message.
pub fn pq_signed_message(
	domain: &[u8],
	account: &AccountId32,
	key_included: bool,
	key_hash: &[u8; 32],
	payload: &[u8],
) -> Vec<u8> {
	let mut m = Vec::with_capacity(domain.len() + 32 + 1 + 32 + payload.len());
	m.extend_from_slice(domain);
	m.extend_from_slice(account.as_ref());
	m.push(key_included as u8);
	m.extend_from_slice(key_hash);
	m.extend_from_slice(payload);
	m
}

/// A PQ public key (a single-key account's key, or the PQ half of a [`HybridKey`]).
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq,
	PartialEq,
	Ord,
	PartialOrd,
	Clone,
	Encode,
	Decode,
	DecodeWithMemTracking,
	MaxEncodedLen,
	Debug,
	TypeInfo,
)]
pub enum PqPublicKey {
	/// An ML-DSA-65 public key.
	#[cfg(feature = "ml-dsa-65")]
	#[codec(index = 200)]
	MlDsa65(Box<ml_dsa65::Public>),
	/// An ML-DSA-87 public key.
	#[cfg(feature = "ml-dsa-87")]
	#[codec(index = 201)]
	MlDsa87(Box<ml_dsa87::Public>),
	/// An FN-DSA-512 public key.
	#[cfg(feature = "fn-dsa-512")]
	#[codec(index = 202)]
	FnDsa512(Box<fn_dsa512::Public>),
	/// An ML-DSA-44 public key.
	#[cfg(feature = "ml-dsa-44")]
	#[codec(index = 204)]
	MlDsa44(Box<ml_dsa44::Public>),
	/// An FN-DSA-1024 public key.
	#[cfg(feature = "fn-dsa-1024")]
	#[codec(index = 205)]
	FnDsa1024(Box<fn_dsa1024::Public>),
}

/// A PQ signature (the PQ half of a [`HybridSignature`], or an upgrade proof).
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq, PartialEq, Clone, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, Debug, TypeInfo,
)]
pub enum PqSignature {
	/// An ML-DSA-65 signature.
	#[cfg(feature = "ml-dsa-65")]
	#[codec(index = 200)]
	MlDsa65(Box<ml_dsa65::Signature>),
	/// An ML-DSA-87 signature.
	#[cfg(feature = "ml-dsa-87")]
	#[codec(index = 201)]
	MlDsa87(Box<ml_dsa87::Signature>),
	/// An FN-DSA-512 signature.
	#[cfg(feature = "fn-dsa-512")]
	#[codec(index = 202)]
	FnDsa512(Box<fn_dsa512::Signature>),
	/// An ML-DSA-44 signature.
	#[cfg(feature = "ml-dsa-44")]
	#[codec(index = 204)]
	MlDsa44(Box<ml_dsa44::Signature>),
	/// An FN-DSA-1024 signature.
	#[cfg(feature = "fn-dsa-1024")]
	#[codec(index = 205)]
	FnDsa1024(Box<fn_dsa1024::Signature>),
}

impl PqPublicKey {
	/// The scheme's codec index.
	pub fn tag(&self) -> u8 {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(_) => 200,
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(_) => 201,
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(_) => 202,
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(_) => 204,
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(_) => 205,
		}
	}

	/// The raw key bytes.
	pub fn as_bytes(&self) -> &[u8] {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(k) => &k.0[..],
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(k) => &k.0[..],
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(k) => &k.0[..],
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(k) => &k.0[..],
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(k) => &k.0[..],
		}
	}

	/// Does this key belong to a known family of keys anyone can sign for? For key registration
	/// and import; verification doesn't call it.
	pub fn is_degenerate(&self) -> bool {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(k) => ml_dsa65::is_degenerate(k),
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(k) => ml_dsa87::is_degenerate(k),
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(k) => fn_dsa512::is_degenerate(k),
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(k) => ml_dsa44::is_degenerate(k),
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(k) => fn_dsa1024::is_degenerate(k),
		}
	}

	/// The id of the native account of this key ([`pq_account_id`]).
	pub fn account_id(&self) -> AccountId32 {
		pq_account_id(self.tag(), self.as_bytes())
	}

	/// Verify a `signature` (empty context) over `message`, with the `sp-io` host function.
	pub fn verify(&self, signature: &PqSignature, message: &[u8]) -> bool {
		match (self, signature) {
			#[cfg(feature = "ml-dsa-65")]
			(Self::MlDsa65(k), PqSignature::MlDsa65(s)) => sp_io::crypto::ml_dsa65_verify(s, message, k),
			#[cfg(feature = "ml-dsa-87")]
			(Self::MlDsa87(k), PqSignature::MlDsa87(s)) => sp_io::crypto::ml_dsa87_verify(s, message, k),
			#[cfg(feature = "fn-dsa-512")]
			(Self::FnDsa512(k), PqSignature::FnDsa512(s)) => sp_io::crypto::fn_dsa512_verify(s, message, k),
			#[cfg(feature = "ml-dsa-44")]
			(Self::MlDsa44(k), PqSignature::MlDsa44(s)) => sp_io::crypto::ml_dsa44_verify(s, message, k),
			#[cfg(feature = "fn-dsa-1024")]
			(Self::FnDsa1024(k), PqSignature::FnDsa1024(s)) => {
				sp_io::crypto::fn_dsa1024_verify(s, message, k)
			},
			#[allow(unreachable_patterns)]
			_ => false,
		}
	}
}

impl PqSignature {
	/// The scheme's codec index.
	pub fn tag(&self) -> u8 {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(_) => 200,
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(_) => 201,
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(_) => 202,
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(_) => 204,
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(_) => 205,
		}
	}
}

/// A classical public key (the classical half of a [`HybridKey`]). Codec indices match
/// [`MultiSigner`].
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq,
	PartialEq,
	Ord,
	PartialOrd,
	Clone,
	Encode,
	Decode,
	DecodeWithMemTracking,
	MaxEncodedLen,
	Debug,
	TypeInfo,
)]
pub enum EcPublicKey {
	/// An Ed25519 public key.
	#[codec(index = 0)]
	Ed25519(ed25519::Public),
	/// An Sr25519 public key.
	#[codec(index = 1)]
	Sr25519(sr25519::Public),
	/// An ECDSA/secp256k1 public key (blake2-256 of the message).
	#[codec(index = 2)]
	Ecdsa(ecdsa::Public),
	/// An ECDSA/secp256k1 public key with Ethereum hashing (keccak-256 of the message).
	#[codec(index = 3)]
	Eth(ecdsa::KeccakPublic),
}

/// A classical signature (the classical half of a [`HybridSignature`]). Codec indices match
/// [`MultiSignature`].
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq, PartialEq, Clone, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, Debug, TypeInfo,
)]
pub enum EcSignature {
	/// An Ed25519 signature.
	#[codec(index = 0)]
	Ed25519(ed25519::Signature),
	/// An Sr25519 signature.
	#[codec(index = 1)]
	Sr25519(sr25519::Signature),
	/// An ECDSA/secp256k1 signature.
	#[codec(index = 2)]
	Ecdsa(ecdsa::Signature),
	/// An ECDSA/secp256k1 signature with Ethereum hashing.
	#[codec(index = 3)]
	Eth(ecdsa::KeccakSignature),
}

impl EcPublicKey {
	/// The key as a [`MultiSigner`].
	pub fn to_multi_signer(&self) -> MultiSigner {
		match self {
			Self::Ed25519(k) => MultiSigner::Ed25519(*k),
			Self::Sr25519(k) => MultiSigner::Sr25519(*k),
			Self::Ecdsa(k) => MultiSigner::Ecdsa(*k),
			Self::Eth(k) => MultiSigner::Eth(*k),
		}
	}

	/// The classical account id of this key (as [`MultiSigner`] derives it).
	pub fn account_id(&self) -> AccountId32 {
		self.to_multi_signer().into_account()
	}

	/// Verify a classical `signature` over `message` with [`MultiSignature`]'s checks.
	pub fn verify(&self, signature: &EcSignature, message: &[u8]) -> bool {
		let sig = match (self, signature) {
			(Self::Ed25519(_), EcSignature::Ed25519(s)) => MultiSignature::Ed25519(*s),
			(Self::Sr25519(_), EcSignature::Sr25519(s)) => MultiSignature::Sr25519(*s),
			(Self::Ecdsa(_), EcSignature::Ecdsa(s)) => MultiSignature::Ecdsa(*s),
			(Self::Eth(_), EcSignature::Eth(s)) => MultiSignature::Eth(*s),
			_ => return false,
		};
		sig.verify(message, &self.account_id())
	}
}

/// A 2-of-2 hybrid key: the upgraded account's own classical key and one PQ key, both required.
///
/// ```text
/// classical half: EC.Sign(sk, payload)
/// PQ half:        PQ.Sign(sk, pq_signed_message(HYBRID_TX_DOMAIN, account, 0, key_hash, payload))
/// ```
///
/// The classical half signs the plain payload, exactly as a classical signature for the account
/// does, so existing hardware wallets can produce it. A hybrid key is meant to be owned by one
/// party: shared control belongs in a multisig.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq,
	PartialEq,
	Ord,
	PartialOrd,
	Clone,
	Encode,
	Decode,
	DecodeWithMemTracking,
	MaxEncodedLen,
	Debug,
	TypeInfo,
)]
pub struct HybridKey {
	/// The classical key (the upgraded account's own key).
	pub ec: EcPublicKey,
	/// The PQ key.
	pub pq: PqPublicKey,
}

impl HybridKey {
	/// The account this key belongs to: the classical account of its classical half.
	pub fn account_id(&self) -> AccountId32 {
		self.ec.account_id()
	}

	/// The hash the PQ half commits to: [`PqMultiSigner::key_hash`] of this key.
	pub fn key_hash(&self) -> [u8; 32] {
		let mut data = Vec::with_capacity(1 + self.encoded_size());
		data.push(HYBRID_INDEX);
		self.encode_to(&mut data);
		sp_io::hashing::blake2_256(&data)
	}

	/// The message the PQ half signs for `payload` by `account`. An external PQ signer (an HSM
	/// or KMS) signs this, with an empty context.
	pub fn pq_message(&self, account: &AccountId32, payload: &[u8]) -> Vec<u8> {
		pq_signed_message(HYBRID_TX_DOMAIN, account, false, &self.key_hash(), payload)
	}
}

/// A hybrid signature: both halves, for an account whose [`HybridKey`] is registered. It never
/// carries the key: that always comes from the registry.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq, PartialEq, Clone, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, Debug, TypeInfo,
)]
pub struct HybridSignature {
	/// The classical half, over the plain payload.
	pub ec: EcSignature,
	/// The PQ half, over [`HybridKey::pq_message`].
	pub pq: PqSignature,
}

impl HybridSignature {
	/// Verify `payload` signed by `signer` whose registered key is `registered`.
	///
	/// Checks, in order: `signer` is an unmarked (classical) id, the registered key is a hybrid
	/// key whose classical half is `signer`'s key, the signature's schemes match the key's, the
	/// classical half verifies over `payload`, and the PQ half over [`HybridKey::pq_message`].
	pub fn verify(
		&self,
		payload: &[u8],
		signer: &AccountId32,
		registered: Option<PqMultiSigner>,
	) -> bool {
		if is_pq_account_id(signer) {
			return false;
		}
		let Some(PqMultiSigner::Hybrid(key)) = registered else { return false };
		// `EcPublicKey::verify` and `PqPublicKey::verify` also reject a signature of another
		// scheme.
		&key.account_id() == signer &&
			key.pq.tag() == self.pq.tag() &&
			// The cheap classical half first.
			key.ec.verify(&self.ec, payload) &&
			key.pq.verify(&self.pq, &key.pq_message(signer, payload))
	}
}

/// A single-key PQ signature, with or without the signer's public key.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq, PartialEq, Clone, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, Debug, TypeInfo,
)]
pub struct SignatureWithKey<Public, Signature> {
	/// The signer's public key, if included (native accounts only).
	pub public: Option<Public>,
	/// The signature.
	pub signature: Signature,
}

/// A public key of any supported scheme: the signer type of [`PqMultiSignature`], and the key an
/// account registers.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq,
	PartialEq,
	Ord,
	PartialOrd,
	Clone,
	Encode,
	Decode,
	DecodeWithMemTracking,
	MaxEncodedLen,
	Debug,
	TypeInfo,
)]
pub enum PqMultiSigner {
	/// An Ed25519 public key.
	#[codec(index = 0)]
	Ed25519(ed25519::Public),
	/// An Sr25519 public key.
	#[codec(index = 1)]
	Sr25519(sr25519::Public),
	/// An ECDSA/secp256k1 public key.
	#[codec(index = 2)]
	Ecdsa(ecdsa::Public),
	/// An ECDSA/secp256k1 public key with an Ethereum-derived account id.
	#[codec(index = 3)]
	Eth(ecdsa::KeccakPublic),
	/// An ML-DSA-65 public key.
	#[cfg(feature = "ml-dsa-65")]
	#[codec(index = 200)]
	MlDsa65(Box<ml_dsa65::Public>),
	/// An ML-DSA-87 public key.
	#[cfg(feature = "ml-dsa-87")]
	#[codec(index = 201)]
	MlDsa87(Box<ml_dsa87::Public>),
	/// An FN-DSA-512 public key.
	#[cfg(feature = "fn-dsa-512")]
	#[codec(index = 202)]
	FnDsa512(Box<fn_dsa512::Public>),
	/// An ML-DSA-44 public key.
	#[cfg(feature = "ml-dsa-44")]
	#[codec(index = 204)]
	MlDsa44(Box<ml_dsa44::Public>),
	/// An FN-DSA-1024 public key.
	#[cfg(feature = "fn-dsa-1024")]
	#[codec(index = 205)]
	FnDsa1024(Box<fn_dsa1024::Public>),
	/// A 2-of-2 hybrid key (registered for an upgraded classical account).
	#[codec(index = 210)]
	Hybrid(Box<HybridKey>),
}

impl PqMultiSigner {
	/// The single PQ key, if this is one (not a hybrid key).
	pub fn single_pq_key(&self) -> Option<PqPublicKey> {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(k) => Some(PqPublicKey::MlDsa65(k.clone())),
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(k) => Some(PqPublicKey::MlDsa87(k.clone())),
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(k) => Some(PqPublicKey::FnDsa512(k.clone())),
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(k) => Some(PqPublicKey::MlDsa44(k.clone())),
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(k) => Some(PqPublicKey::FnDsa1024(k.clone())),
			_ => None,
		}
	}

	/// The PQ key: a single PQ key, or a hybrid key's PQ half.
	pub fn pq_key(&self) -> Option<PqPublicKey> {
		match self {
			Self::Hybrid(k) => Some(k.pq.clone()),
			other => other.single_pq_key(),
		}
	}

	/// Is this a classical key?
	pub fn is_classical(&self) -> bool {
		self.pq_key().is_none()
	}

	/// The hash a PQ signature commits to: `blake2_256(SCALE(self))`.
	pub fn key_hash(&self) -> [u8; 32] {
		self.using_encoded(sp_io::hashing::blake2_256)
	}

	/// Does this key contain a PQ key of a known family anyone can sign for? For key registration
	/// and import; verification doesn't call it.
	pub fn is_degenerate(&self) -> bool {
		self.pq_key().is_some_and(|k| k.is_degenerate())
	}

	/// Can this key be registered for `account` as an in-place upgrade? A single PQ key always
	/// can; a hybrid key only if its classical half is `account`'s own key. Native (marked) and
	/// Ethereum-derived ids can't be upgraded, nor can a hybrid key with an Ethereum classical
	/// half.
	pub fn can_upgrade(&self, account: &AccountId32) -> bool {
		if is_pq_account_id(account) || is_eth_derived_account_id(account) {
			return false;
		}
		match self {
			Self::Hybrid(k) => !matches!(k.ec, EcPublicKey::Eth(_)) && &k.account_id() == account,
			other => other.single_pq_key().is_some(),
		}
	}

	/// The message of the proof of possession that registers this key for the classical
	/// `account`: `UPGRADE_DOMAIN || account_id || key_hash`. The key's PQ half signs it (empty
	/// context); the classical key's consent is the registering transaction itself.
	pub fn upgrade_message(&self, account: &AccountId32) -> Vec<u8> {
		let mut m = Vec::with_capacity(UPGRADE_DOMAIN.len() + 64);
		m.extend_from_slice(UPGRADE_DOMAIN);
		m.extend_from_slice(account.as_ref());
		m.extend_from_slice(&self.key_hash());
		m
	}

	/// Check the proof of possession for registering this key for `account`: a signature by the
	/// key's PQ half over [`Self::upgrade_message`].
	pub fn verify_upgrade_proof(&self, account: &AccountId32, proof: &PqSignature) -> bool {
		match self.pq_key() {
			Some(pq) => pq.verify(proof, &self.upgrade_message(account)),
			None => false,
		}
	}
}

impl IdentifyAccount for PqMultiSigner {
	type AccountId = AccountId32;
	fn into_account(self) -> AccountId32 {
		match self {
			Self::Ed25519(k) => MultiSigner::Ed25519(k).into_account(),
			Self::Sr25519(k) => MultiSigner::Sr25519(k).into_account(),
			Self::Ecdsa(k) => MultiSigner::Ecdsa(k).into_account(),
			Self::Eth(k) => MultiSigner::Eth(k).into_account(),
			// A hybrid key belongs to the account of its classical half.
			Self::Hybrid(k) => k.account_id(),
			pq => pq.single_pq_key().expect("all other variants are single PQ keys").account_id(),
		}
	}
}

impl From<MultiSigner> for PqMultiSigner {
	fn from(x: MultiSigner) -> Self {
		match x {
			MultiSigner::Ed25519(k) => Self::Ed25519(k),
			MultiSigner::Sr25519(k) => Self::Sr25519(k),
			MultiSigner::Ecdsa(k) => Self::Ecdsa(k),
			MultiSigner::Eth(k) => Self::Eth(k),
		}
	}
}

impl From<PqPublicKey> for PqMultiSigner {
	fn from(x: PqPublicKey) -> Self {
		match x {
			#[cfg(feature = "ml-dsa-65")]
			PqPublicKey::MlDsa65(k) => Self::MlDsa65(k),
			#[cfg(feature = "ml-dsa-87")]
			PqPublicKey::MlDsa87(k) => Self::MlDsa87(k),
			#[cfg(feature = "fn-dsa-512")]
			PqPublicKey::FnDsa512(k) => Self::FnDsa512(k),
			#[cfg(feature = "ml-dsa-44")]
			PqPublicKey::MlDsa44(k) => Self::MlDsa44(k),
			#[cfg(feature = "fn-dsa-1024")]
			PqPublicKey::FnDsa1024(k) => Self::FnDsa1024(k),
		}
	}
}

impl From<HybridKey> for PqMultiSigner {
	fn from(x: HybridKey) -> Self {
		Self::Hybrid(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-65")]
impl From<ml_dsa65::Public> for PqMultiSigner {
	fn from(x: ml_dsa65::Public) -> Self {
		Self::MlDsa65(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-65")]
impl From<ml_dsa65::Public> for PqPublicKey {
	fn from(x: ml_dsa65::Public) -> Self {
		Self::MlDsa65(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-65")]
impl From<ml_dsa65::Signature> for PqSignature {
	fn from(x: ml_dsa65::Signature) -> Self {
		Self::MlDsa65(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-87")]
impl From<ml_dsa87::Public> for PqMultiSigner {
	fn from(x: ml_dsa87::Public) -> Self {
		Self::MlDsa87(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-87")]
impl From<ml_dsa87::Public> for PqPublicKey {
	fn from(x: ml_dsa87::Public) -> Self {
		Self::MlDsa87(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-87")]
impl From<ml_dsa87::Signature> for PqSignature {
	fn from(x: ml_dsa87::Signature) -> Self {
		Self::MlDsa87(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-512")]
impl From<fn_dsa512::Public> for PqMultiSigner {
	fn from(x: fn_dsa512::Public) -> Self {
		Self::FnDsa512(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-512")]
impl From<fn_dsa512::Public> for PqPublicKey {
	fn from(x: fn_dsa512::Public) -> Self {
		Self::FnDsa512(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-512")]
impl From<fn_dsa512::Signature> for PqSignature {
	fn from(x: fn_dsa512::Signature) -> Self {
		Self::FnDsa512(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-44")]
impl From<ml_dsa44::Public> for PqMultiSigner {
	fn from(x: ml_dsa44::Public) -> Self {
		Self::MlDsa44(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-44")]
impl From<ml_dsa44::Public> for PqPublicKey {
	fn from(x: ml_dsa44::Public) -> Self {
		Self::MlDsa44(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-44")]
impl From<ml_dsa44::Signature> for PqSignature {
	fn from(x: ml_dsa44::Signature) -> Self {
		Self::MlDsa44(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-1024")]
impl From<fn_dsa1024::Public> for PqMultiSigner {
	fn from(x: fn_dsa1024::Public) -> Self {
		Self::FnDsa1024(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-1024")]
impl From<fn_dsa1024::Public> for PqPublicKey {
	fn from(x: fn_dsa1024::Public) -> Self {
		Self::FnDsa1024(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-1024")]
impl From<fn_dsa1024::Signature> for PqSignature {
	fn from(x: fn_dsa1024::Signature) -> Self {
		Self::FnDsa1024(Box::new(x))
	}
}

/// A signature of any supported scheme, for chains that accept PQ account keys.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(
	Eq, PartialEq, Clone, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, Debug, TypeInfo,
)]
pub enum PqMultiSignature {
	/// An Ed25519 signature.
	#[codec(index = 0)]
	Ed25519(ed25519::Signature),
	/// An Sr25519 signature.
	#[codec(index = 1)]
	Sr25519(sr25519::Signature),
	/// An ECDSA/secp256k1 signature.
	#[codec(index = 2)]
	Ecdsa(ecdsa::Signature),
	/// An ECDSA/secp256k1 signature with an Ethereum-derived account id.
	#[codec(index = 3)]
	Eth(ecdsa::KeccakSignature),
	/// An ML-DSA-65 signature, with or without the signer's public key.
	#[cfg(feature = "ml-dsa-65")]
	#[codec(index = 200)]
	MlDsa65(Box<SignatureWithKey<ml_dsa65::Public, ml_dsa65::Signature>>),
	/// An ML-DSA-87 signature, with or without the signer's public key.
	#[cfg(feature = "ml-dsa-87")]
	#[codec(index = 201)]
	MlDsa87(Box<SignatureWithKey<ml_dsa87::Public, ml_dsa87::Signature>>),
	/// An FN-DSA-512 signature, with or without the signer's public key.
	#[cfg(feature = "fn-dsa-512")]
	#[codec(index = 202)]
	FnDsa512(Box<SignatureWithKey<fn_dsa512::Public, fn_dsa512::Signature>>),
	/// An ML-DSA-44 signature, with or without the signer's public key.
	#[cfg(feature = "ml-dsa-44")]
	#[codec(index = 204)]
	MlDsa44(Box<SignatureWithKey<ml_dsa44::Public, ml_dsa44::Signature>>),
	/// An FN-DSA-1024 signature, with or without the signer's public key.
	#[cfg(feature = "fn-dsa-1024")]
	#[codec(index = 205)]
	FnDsa1024(Box<SignatureWithKey<fn_dsa1024::Public, fn_dsa1024::Signature>>),
	/// A 2-of-2 hybrid signature for an upgraded account.
	#[codec(index = 210)]
	Hybrid(Box<HybridSignature>),
}

impl PqMultiSignature {
	/// The single-key PQ signature and its included key, if this is one.
	pub fn single_pq_parts(&self) -> Option<(PqSignature, Option<PqPublicKey>)> {
		match self {
			#[cfg(feature = "ml-dsa-65")]
			Self::MlDsa65(s) => Some((
				PqSignature::MlDsa65(Box::new(s.signature)),
				s.public.map(|p| PqPublicKey::MlDsa65(Box::new(p))),
			)),
			#[cfg(feature = "ml-dsa-87")]
			Self::MlDsa87(s) => Some((
				PqSignature::MlDsa87(Box::new(s.signature)),
				s.public.map(|p| PqPublicKey::MlDsa87(Box::new(p))),
			)),
			#[cfg(feature = "fn-dsa-512")]
			Self::FnDsa512(s) => Some((
				PqSignature::FnDsa512(Box::new(s.signature)),
				s.public.map(|p| PqPublicKey::FnDsa512(Box::new(p))),
			)),
			#[cfg(feature = "ml-dsa-44")]
			Self::MlDsa44(s) => Some((
				PqSignature::MlDsa44(Box::new(s.signature)),
				s.public.map(|p| PqPublicKey::MlDsa44(Box::new(p))),
			)),
			#[cfg(feature = "fn-dsa-1024")]
			Self::FnDsa1024(s) => Some((
				PqSignature::FnDsa1024(Box::new(s.signature)),
				s.public.map(|p| PqPublicKey::FnDsa1024(Box::new(p))),
			)),
			_ => None,
		}
	}

	/// The classical signature, if this is one.
	pub fn classical(&self) -> Option<MultiSignature> {
		match self {
			Self::Ed25519(s) => Some(MultiSignature::Ed25519(*s)),
			Self::Sr25519(s) => Some(MultiSignature::Sr25519(*s)),
			Self::Ecdsa(s) => Some(MultiSignature::Ecdsa(*s)),
			Self::Eth(s) => Some(MultiSignature::Eth(*s)),
			_ => None,
		}
	}

	/// Is this a PQ signature (single-key or hybrid)?
	pub fn is_post_quantum(&self) -> bool {
		self.classical().is_none()
	}

	/// Verify `message` signed by `signer`. `account_key` returns `signer`'s registered key; it is
	/// called at most once, and only when needed:
	///
	/// - a classical signature: rejected for a marked id, and for an account with a registered key
	///   (an upgraded account);
	/// - a single-key PQ signature: for a marked (native) id, the included key or else the
	///   registered one, which must hash to the id; for an unmarked (upgraded) id, the registered
	///   key, which an included key must equal. Then the signature over [`pq_signed_message`];
	/// - a hybrid signature: see [`HybridSignature::verify`].
	pub fn verify_with_keys(
		&self,
		message: &[u8],
		signer: &AccountId32,
		account_key: impl FnOnce(&AccountId32) -> Option<PqMultiSigner>,
	) -> bool {
		if let Some(classical) = self.classical() {
			return !is_pq_account_id(signer) &&
				account_key(signer).is_none() &&
				classical.verify(message, signer);
		}
		if let Self::Hybrid(s) = self {
			return s.verify(message, signer, account_key(signer));
		}
		let Some((signature, included)) = self.single_pq_parts() else { return false };
		let key = if is_pq_account_id(signer) {
			let key = match &included {
				Some(k) => k.clone(),
				None => match account_key(signer).and_then(|k| k.single_pq_key()) {
					Some(k) => k,
					None => return false,
				},
			};
			if &key.account_id() != signer {
				return false;
			}
			key
		} else {
			// An upgraded classical account: only its registered key counts.
			match account_key(signer).and_then(|k| k.single_pq_key()) {
				Some(k) if included.as_ref().map_or(true, |i| *i == k) => k,
				_ => return false,
			}
		};
		if key.tag() != signature.tag() {
			return false;
		}
		let key_hash = PqMultiSigner::from(key.clone()).key_hash();
		let m = pq_signed_message(PQ_TX_DOMAIN, signer, included.is_some(), &key_hash, message);
		key.verify(&signature, &m)
	}
}

impl Verify for PqMultiSignature {
	type Signer = PqMultiSigner;

	/// Without the account-key registry: classical signatures for unmarked ids, and PQ
	/// signatures that include their key for native ids.
	fn verify<L: Lazy<[u8]>>(&self, mut msg: L, signer: &AccountId32) -> bool {
		self.verify_with_keys(msg.get(), signer, |_| None)
	}

	/// With the account-key registry: `account_key` returns the SCALE-encoded [`PqMultiSigner`]
	/// registered for an account. An entry that doesn't decode rejects every signature.
	fn verify_with_account_keys<L: Lazy<[u8]>, F: FnOnce(&AccountId32) -> Option<Vec<u8>>>(
		&self,
		mut msg: L,
		signer: &AccountId32,
		account_key: F,
	) -> bool {
		let mut undecodable = false;
		let valid = self.verify_with_keys(msg.get(), signer, |who| {
			let encoded = account_key(who)?;
			let key = PqMultiSigner::decode(&mut &encoded[..]).ok();
			undecodable = key.is_none();
			key
		});
		valid && !undecodable
	}
}

impl From<MultiSignature> for PqMultiSignature {
	fn from(x: MultiSignature) -> Self {
		match x {
			MultiSignature::Ed25519(s) => Self::Ed25519(s),
			MultiSignature::Sr25519(s) => Self::Sr25519(s),
			MultiSignature::Ecdsa(s) => Self::Ecdsa(s),
			MultiSignature::Eth(s) => Self::Eth(s),
		}
	}
}

impl From<HybridSignature> for PqMultiSignature {
	fn from(x: HybridSignature) -> Self {
		Self::Hybrid(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-65")]
impl From<SignatureWithKey<ml_dsa65::Public, ml_dsa65::Signature>> for PqMultiSignature {
	fn from(x: SignatureWithKey<ml_dsa65::Public, ml_dsa65::Signature>) -> Self {
		Self::MlDsa65(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-87")]
impl From<SignatureWithKey<ml_dsa87::Public, ml_dsa87::Signature>> for PqMultiSignature {
	fn from(x: SignatureWithKey<ml_dsa87::Public, ml_dsa87::Signature>) -> Self {
		Self::MlDsa87(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-512")]
impl From<SignatureWithKey<fn_dsa512::Public, fn_dsa512::Signature>> for PqMultiSignature {
	fn from(x: SignatureWithKey<fn_dsa512::Public, fn_dsa512::Signature>) -> Self {
		Self::FnDsa512(Box::new(x))
	}
}

#[cfg(feature = "ml-dsa-44")]
impl From<SignatureWithKey<ml_dsa44::Public, ml_dsa44::Signature>> for PqMultiSignature {
	fn from(x: SignatureWithKey<ml_dsa44::Public, ml_dsa44::Signature>) -> Self {
		Self::MlDsa44(Box::new(x))
	}
}

#[cfg(feature = "fn-dsa-1024")]
impl From<SignatureWithKey<fn_dsa1024::Public, fn_dsa1024::Signature>> for PqMultiSignature {
	fn from(x: SignatureWithKey<fn_dsa1024::Public, fn_dsa1024::Signature>) -> Self {
		Self::FnDsa1024(Box::new(x))
	}
}

#[cfg(all(test, feature = "ml-dsa-65"))]
mod tests {
	use super::*;
	use sp_core::{crypto::Pair as _, ml_dsa65};

	fn hex(bytes: impl AsRef<[u8]>) -> alloc::string::String {
		bytes.as_ref().iter().map(|b| alloc::format!("{b:02x}")).collect()
	}

	fn alice() -> ml_dsa65::Pair {
		ml_dsa65::Pair::from_string("//Alice", None).unwrap()
	}

	fn sign_single(
		pair: &ml_dsa65::Pair,
		account: &AccountId32,
		payload: &[u8],
		include_key: bool,
		rnd: Option<[u8; 32]>,
	) -> PqMultiSignature {
		let key_hash = PqMultiSigner::from(pair.public()).key_hash();
		let m = pq_signed_message(PQ_TX_DOMAIN, account, include_key, &key_hash, payload);
		let signature = match rnd {
			Some(rnd) => pair.sign_with_rnd(&m, b"", rnd).unwrap(),
			None => pair.sign(&m),
		};
		SignatureWithKey { public: include_key.then(|| pair.public()), signature }.into()
	}

	fn hybrid(ec: &sr25519::Pair, pq: &ml_dsa65::Pair) -> HybridKey {
		HybridKey { ec: EcPublicKey::Sr25519(ec.public()), pq: pq.public().into() }
	}

	fn sign_hybrid(ec: &sr25519::Pair, pq: &ml_dsa65::Pair, payload: &[u8]) -> PqMultiSignature {
		let key = hybrid(ec, pq);
		let pq_sig = pq.sign(&key.pq_message(&key.account_id(), payload));
		HybridSignature { ec: EcSignature::Sr25519(ec.sign(payload)), pq: pq_sig.into() }.into()
	}

	#[test]
	fn classical_encoding_matches_multi_signature() {
		let pair = sr25519::Pair::from_string("//Alice", None).unwrap();
		let sig = pair.sign(b"msg");
		let theirs = MultiSignature::from(sig);
		assert_eq!(PqMultiSignature::from(theirs.clone()).encode(), theirs.encode());
		let signer = MultiSigner::from(pair.public());
		assert_eq!(PqMultiSigner::from(signer.clone()).encode(), signer.encode());
		assert_eq!(PqMultiSigner::from(signer.clone()).into_account(), signer.into_account());
	}

	#[test]
	fn native_account_signatures() {
		let pair = alice();
		let who = PqMultiSigner::from(pair.public()).into_account();
		assert!(is_pq_account_id(&who));
		let with_key = sign_single(&pair, &who, b"payload", true, None);
		assert!(with_key.verify(&b"payload"[..], &who));
		assert!(!with_key.verify(&b"other"[..], &who));

		// Without its key, the signature needs the registry.
		let without_key = sign_single(&pair, &who, b"payload", false, None);
		assert!(!without_key.verify(&b"payload"[..], &who));
		let registered = Some(PqMultiSigner::from(pair.public()).encode());
		assert!(without_key.verify_with_account_keys(&b"payload"[..], &who, |_| registered));

		// The included key can't be stripped or added: `key_included` is signed.
		let PqMultiSignature::MlDsa65(mut s) = with_key.clone() else { unreachable!() };
		s.public = None;
		let stripped = PqMultiSignature::MlDsa65(s);
		let key = PqMultiSigner::from(pair.public());
		assert!(!stripped.verify_with_keys(b"payload", &who, |_| Some(key.clone())));
		let PqMultiSignature::MlDsa65(mut s) = without_key else { unreachable!() };
		s.public = Some(pair.public());
		assert!(!PqMultiSignature::MlDsa65(s).verify(&b"payload"[..], &who));

		// Bound to the account.
		let other =
			PqMultiSigner::from(ml_dsa65::Pair::from_string("//Bob", None).unwrap().public())
				.into_account();
		assert!(!with_key.verify(&b"payload"[..], &other));
	}

	#[test]
	fn classical_signatures_rejected_for_marked_and_upgraded_accounts() {
		let ec = sr25519::Pair::from_string("//Alice", None).unwrap();
		let who = MultiSigner::from(ec.public()).into_account();
		let sig = PqMultiSignature::from(MultiSignature::from(ec.sign(b"payload")));
		assert!(sig.verify(&b"payload"[..], &who));
		let key = Some(PqMultiSigner::from(alice().public()).encode());
		assert!(!sig.verify_with_account_keys(&b"payload"[..], &who, |_| key));

		let mut marked: [u8; 32] = who.clone().into();
		marked[PQ_MARKER_RANGE].copy_from_slice(&PQ_MARKER);
		assert!(!sig.verify(&b"payload"[..], &AccountId32::from(marked)));
	}

	#[test]
	fn upgraded_account_single_pq_key() {
		let ec = sr25519::Pair::from_string("//Alice", None).unwrap();
		let who = MultiSigner::from(ec.public()).into_account();
		let pq = alice();
		let key = PqMultiSigner::from(pq.public());
		let sig = sign_single(&pq, &who, b"payload", false, None);
		assert!(!sig.verify(&b"payload"[..], &who), "needs the registry");
		assert!(sig.verify_with_keys(b"payload", &who, |_| Some(key.clone())));

		// The registered key decides: another key, a hybrid key or nothing fail.
		let bob = ml_dsa65::Pair::from_string("//Bob", None).unwrap();
		assert!(!sig.verify_with_keys(b"payload", &who, |_| Some(bob.public().into())));
		assert!(!sig.verify_with_keys(b"payload", &who, |_| Some(hybrid(&ec, &pq).into())));

		// An included key must equal the registered one.
		let with_key = sign_single(&pq, &who, b"payload", true, None);
		assert!(with_key.verify_with_keys(b"payload", &who, |_| Some(key.clone())));
		let bob_sig = sign_single(&bob, &who, b"payload", true, None);
		assert!(!bob_sig.verify_with_keys(b"payload", &who, |_| Some(key.clone())));

		// An undecodable registry entry rejects.
		assert!(!sig.verify_with_account_keys(&b"payload"[..], &who, |_| Some(vec![0xff])));
	}

	#[test]
	fn hybrid_signatures() {
		let ec = sr25519::Pair::from_string("//Alice", None).unwrap();
		let pq = alice();
		let key = hybrid(&ec, &pq);
		let who = key.account_id();
		assert_eq!(who, MultiSigner::from(ec.public()).into_account());
		let registered = PqMultiSigner::from(key.clone());
		let sig = sign_hybrid(&ec, &pq, b"payload");
		assert!(sig.verify_with_keys(b"payload", &who, |_| Some(registered.clone())));
		assert!(!sig.verify_with_keys(b"other", &who, |_| Some(registered.clone())));
		assert!(!sig.verify(&b"payload"[..], &who), "needs the registry");
		assert!(!sig.verify_with_keys(b"payload", &who, |_| Some(pq.public().into())));

		// Both halves are required, each over its own message.
		let PqMultiSignature::Hybrid(h) = sig.clone() else { unreachable!() };
		let bob = sr25519::Pair::from_string("//Bob", None).unwrap();
		let mut bad = (*h).clone();
		bad.ec = EcSignature::Sr25519(bob.sign(b"payload"));
		assert!(!PqMultiSignature::from(bad)
			.verify_with_keys(b"payload", &who, |_| { Some(registered.clone()) }));
		let mut bad = (*h).clone();
		bad.pq = pq.sign(b"payload").into();
		assert!(!PqMultiSignature::from(bad)
			.verify_with_keys(b"payload", &who, |_| { Some(registered.clone()) }));
		// The classical half alone is a plain classical signature, which is rejected.
		let ec_only = PqMultiSignature::Sr25519(ec.sign(b"payload"));
		assert!(!ec_only.verify_with_keys(b"payload", &who, |_| Some(registered.clone())));
	}

	#[test]
	fn upgrades() {
		let ec = sr25519::Pair::from_string("//Alice", None).unwrap();
		let who = MultiSigner::from(ec.public()).into_account();
		let pq = alice();
		for key in [PqMultiSigner::from(pq.public()), hybrid(&ec, &pq).into()] {
			assert!(key.can_upgrade(&who));
			let proof = PqSignature::from(pq.sign(&key.upgrade_message(&who)));
			assert!(key.verify_upgrade_proof(&who, &proof));
			let bob =
				MultiSigner::from(sr25519::Pair::from_string("//Bob", None).unwrap().public())
					.into_account();
			assert!(!key.verify_upgrade_proof(&bob, &proof));
		}
		// A hybrid key only for its classical half's account.
		let bob = sr25519::Pair::from_string("//Bob", None).unwrap();
		assert!(!PqMultiSigner::from(hybrid(&bob, &pq)).can_upgrade(&who));
		// Not for native, Ethereum-derived or classical keys.
		let native = PqMultiSigner::from(pq.public()).into_account();
		assert!(!PqMultiSigner::from(pq.public()).can_upgrade(&native));
		let mut eth = [0xEE; 32];
		eth[..20].copy_from_slice(&[1; 20]);
		assert!(!PqMultiSigner::from(pq.public()).can_upgrade(&eth.into()));
		assert!(!PqMultiSigner::from(MultiSigner::from(ec.public())).can_upgrade(&who));
	}

	/// The same values as the Polymesh PoC (`polymesh-signatures` known answers).
	#[test]
	fn known_answers_match_poc() {
		let h = |b: &[u8]| hex(sp_io::hashing::blake2_256(b));
		let pair = alice();
		let who = PqMultiSigner::from(pair.public()).into_account();
		let sig = sign_single(&pair, &who, b"kat", true, Some([0; 32]));
		assert_eq!(
			[hex(who), h(&sig.encode())],
			[
				"4a0cd0d09e018143a21510f7f927a8b19fb320216d81be7841f8d6be60e0c1da",
				"746fb8c6d10cc76edab6990aacba4bb32e874f080ce1a8c2290068c9dd49c169",
			]
		);
		let ec = sr25519::Pair::from_string("//Alice", None).unwrap();
		let key = hybrid(&ec, &pair);
		let pq_half = PqSignature::from(
			pair.sign_with_rnd(&key.pq_message(&key.account_id(), b"kat"), b"", [0; 32])
				.unwrap(),
		);
		assert_eq!(
			[hex(key.key_hash()), h(&pq_half.encode())],
			[
				"064397953dda4f13c8213d27dd861d9e41704d3a5f74b622ca90088e7674e17a",
				"7be856368151982d9d9afba96b7dc98e2c92e23e2d6909983abfd16eb41aac82",
			]
		);
	}

	#[cfg(all(feature = "ml-dsa-87", feature = "fn-dsa-512"))]
	#[test]
	fn known_answers_match_poc_other_schemes() {
		use sp_core::{fn_dsa512, ml_dsa87};
		let h = |b: &[u8]| hex(sp_io::hashing::blake2_256(b));
		let md87 = ml_dsa87::Pair::from_string("//Alice", None).unwrap();
		let who = PqMultiSigner::from(md87.public()).into_account();
		let m = pq_signed_message(
			PQ_TX_DOMAIN,
			&who,
			true,
			&PqMultiSigner::from(md87.public()).key_hash(),
			b"kat",
		);
		let sig = PqMultiSignature::from(SignatureWithKey {
			public: Some(md87.public()),
			signature: md87.sign_with_rnd(&m, b"", [0; 32]).unwrap(),
		});
		assert_eq!(
			[hex(&who), h(&sig.encode())],
			[
				"35ae4954184e0de556c4918ad5119aec9fb320216d81be78f2ff950aa9935db0",
				"63dd57e528506ad17a2b3068105c678b81b13901a250cec4b5ba561f7962a87a",
			]
		);
		assert!(sig.verify(&b"kat"[..], &who));

		let fn512 = fn_dsa512::Pair::from_string("//Alice", None).unwrap();
		let who = PqMultiSigner::from(fn512.public()).into_account();
		let m = pq_signed_message(
			PQ_TX_DOMAIN,
			&who,
			true,
			&PqMultiSigner::from(fn512.public()).key_hash(),
			b"kat",
		);
		let sig = PqMultiSignature::from(SignatureWithKey {
			public: Some(fn512.public()),
			signature: fn512.sign_with_rnd(&m, b"", [0; 32]).unwrap(),
		});
		assert_eq!(
			[hex(&who), h(&sig.encode())],
			[
				"1c4a15da53c2aa1544105134519d86cb9fb320216d81be78a1df2bae97db1bb4",
				"1fdb537b66ac2a56098580567e37f5cbf91980d5a2a32b15904c758dfea5c959",
			]
		);
		assert!(sig.verify(&b"kat"[..], &who));
	}
}
