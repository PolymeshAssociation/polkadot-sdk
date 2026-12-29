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
//! ML-DSA-65 (FIPS 204, NIST category 3) post-quantum signatures.
//!
//! - Implemented with `libcrux-ml-dsa` (portable code; no SIMD features), "pure" mode.
//! - Keys come from a 64-byte seed ([`crate::pq`]); hard derivation only.
//! - Signing is hedged (fresh randomness from the OS RNG) under `std`; verification accepts hedged
//!   and deterministic signatures.
//! - Public key 1952 bytes, signature 3309 bytes.

impl_ml_dsa!(
	name: "ML-DSA-65",
	backend: ml_dsa_65,
	tag: MlDsa65Tag,
	crypto_id: b"md65",
	hdkd: "MlDsa65HDKD",
	vk: MLDSA65VerificationKey,
	sig: MLDSA65Signature,
	sk: MLDSA65SigningKey,
	public_size: 1952,
	signature_size: 3309,
	k: 6,
	rustcrypto: ml_dsa::MlDsa65,
	l: 5,
	omega: 55,
	c_tilde: 48,
	gamma1_bits: 19,
	gamma2_div: 32,
	w1_bits: 4,
	acvp: "ml_dsa_65",
);
