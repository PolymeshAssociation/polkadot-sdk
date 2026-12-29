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

//! ML-DSA-44 (FIPS 204, NIST category 2) post-quantum signatures.
//!
//! Same design as [`crate::ml_dsa65`]. Public key 1312 bytes, signature 2420 bytes.

impl_ml_dsa!(
	name: "ML-DSA-44",
	backend: ml_dsa_44,
	tag: MlDsa44Tag,
	crypto_id: b"md44",
	hdkd: "MlDsa44HDKD",
	vk: MLDSA44VerificationKey,
	sig: MLDSA44Signature,
	sk: MLDSA44SigningKey,
	public_size: 1312,
	signature_size: 2420,
	k: 4,
	rustcrypto: ml_dsa::MlDsa44,
	l: 4,
	omega: 80,
	c_tilde: 32,
	gamma1_bits: 17,
	gamma2_div: 88,
	w1_bits: 6,
	acvp: "ml_dsa_44",
);
