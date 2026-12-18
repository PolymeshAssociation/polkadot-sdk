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
//! FN-DSA-512 (Falcon, draft FIPS 206, NIST category 1) post-quantum signatures, **padded
//! signature format only** ("Falcon-padded-512").
//!
//! **Provisional:** FIPS 206 is not published yet, so the key and signature encodings could
//! still change.
//!
//! - Implemented with the `fn-dsa` crates (0.4), "pure" mode (`HASH_ID_RAW`). Public key 897 bytes.
//! - **Signatures use the padded format: always exactly 666 bytes.** That is the compressed
//!   encoding followed by zero bytes; the signer re-signs (with fresh randomness) in the rare case
//!   that the compressed encoding doesn't fit. The variable-length compressed format (plain
//!   "Falcon-512", up to 752 bytes) and the constant-time format are not supported: a
//!   variable-length signature is valid here only if it fits in 666 bytes and is zero-padded to
//!   exactly 666. A fixed length gives a fixed-size signature type, encoded length and weight.
//! - Keys come from a 64-byte seed ([`crate::pq`]); hard derivation only. Key generation is seeded
//!   with ChaCha20 from the key-generation seed. **Provisional:** replaced by FIPS 206 seed-based
//!   key generation once a FIPS 206 draft defines it.
//! - Signing is randomized, as the Falcon specification intends: a fresh salt and sampler
//!   randomness for every signature, from the OS RNG under `std`. Without an OS RNG it falls back
//!   to randomness derived from the key seed, context and message.
//! - Signing is not available on PolkaVM (`target_env = "polkavm"`): `fn-dsa-sign` needs hardware
//!   floating point there. Key generation (fixed-point) and verification (integer-only) are.

impl_fn_dsa!(
	name: "FN-DSA-512",
	logn: FN_DSA_LOGN_512,
	kgen: KeyPairGenerator512,
	sk: SigningKey512,
	vk: VerifyingKey512,
	tag: FnDsa512Tag,
	crypto_id: b"fn51",
	hdkd: "FnDsa512HDKD",
	keygen_domain: b"substrate:fn-dsa-512:keygen",
	sign_domain: b"substrate:fn-dsa-512:sign",
	public_size: 897,
	signature_size: 666,
);
