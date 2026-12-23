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
//! FN-DSA-1024 (Falcon, draft FIPS 206, NIST category 5) post-quantum signatures, **padded
//! signature format only** ("Falcon-padded-1024").
//!
//! Same design as [`crate::fn_dsa512`] (see there, including the provisional parts). Public key
//! 1793 bytes. **Signatures use the padded format: always exactly 1280 bytes** (the compressed
//! encoding followed by zero bytes). The variable-length compressed format (plain "Falcon-1024",
//! up to 1462 bytes) is not supported: such a signature is valid here only if it fits in 1280
//! bytes and is zero-padded to exactly 1280.

impl_fn_dsa!(
	name: "FN-DSA-1024",
	logn: FN_DSA_LOGN_1024,
	kgen: KeyPairGenerator1024,
	sk: SigningKey1024,
	vk: VerifyingKey1024,
	tag: FnDsa1024Tag,
	crypto_id: b"fn1k",
	hdkd: "FnDsa1024HDKD",
	keygen_domain: b"substrate:fn-dsa-1024:keygen",
	sign_domain: b"substrate:fn-dsa-1024:sign",
	public_size: 1793,
	signature_size: 1280,
);
