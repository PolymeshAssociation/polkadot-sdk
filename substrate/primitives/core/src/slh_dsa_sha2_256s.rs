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
//! SLH-DSA-SHA2-256s (FIPS 205, NIST category 5) post-quantum signatures: stateless
//! hash-based, with the SHA2 instantiation and the "small" parameter set (short signatures, slow
//! signing).
//!
//! - Implemented with the RustCrypto `slh-dsa` crate, "pure" mode.
//! - Keys come from a 64-byte seed ([`crate::pq`]); hard derivation only. FIPS 205
//!   `slh_keygen_internal` takes `SK.seed`, `SK.prf` and `PK.seed` from the key-generation seed.
//! - Signing is hedged (fresh randomness from the OS RNG) under `std`, else the FIPS 205
//!   deterministic variant; verification accepts both.
//! - Public key 64 bytes, signature 29792 bytes.

impl_slh_dsa!(
	name: "SLH-DSA-SHA2-256s",
	params: Sha2_256s,
	fips205: slh_dsa_sha2_256s,
	tag: SlhDsaSha2_256sTag,
	crypto_id: b"sh5s",
	hdkd: "SlhDsaSha2_256sHDKD",
	keygen_domain: b"substrate:slh-dsa-sha2-256s:keygen",
	acvp: "sha2_256s",
	n: 32,
	public_size: 64,
	signature_size: 29792,
);
