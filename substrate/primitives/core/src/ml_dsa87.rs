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
//! ML-DSA-87 (FIPS 204, NIST category 5, the CNSA 2.0 level) post-quantum signatures.
//!
//! Same design as [`crate::ml_dsa65`]. Public key 2592 bytes, signature 4627 bytes.

impl_ml_dsa!(
	name: "ML-DSA-87",
	backend: ml_dsa_87,
	tag: MlDsa87Tag,
	crypto_id: b"md87",
	hdkd: "MlDsa87HDKD",
	vk: MLDSA87VerificationKey,
	sig: MLDSA87Signature,
	sk: MLDSA87SigningKey,
	public_size: 2592,
	signature_size: 4627,
	k: 8,
	rustcrypto: ml_dsa::MlDsa87,
	l: 7,
	omega: 75,
	c_tilde: 64,
	gamma1_bits: 19,
	gamma2_div: 32,
	w1_bits: 4,
	acvp: "ml_dsa_87",
);
