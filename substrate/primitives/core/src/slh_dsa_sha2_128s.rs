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

//! SLH-DSA-SHA2-128s (FIPS 205, NIST category 1) post-quantum signatures.
//!
//! - Implemented with RustCrypto `slh-dsa`, "pure" mode. Hash-based: security rests on SHA-256
//!   only.
//! - Keys come from a 64-byte seed ([`crate::pq`]); hard derivation only.
//! - Signing is hedged (fresh randomness from the OS RNG) under `std`, else deterministic;
//!   verification accepts hedged and deterministic signatures.
//! - Public key 32 bytes, signature 7,856 bytes.

impl_slh_dsa!(
	name: "SLH-DSA-SHA2-128s",
	params: Sha2_128s,
	fips205: slh_dsa_sha2_128s,
	tag: SlhDsaSha2_128sTag,
	crypto_id: b"s128",
	hdkd: "SlhDsaSha2_128sHDKD",
	keygen_domain: b"substrate:slh-dsa-sha2-128s:keygen",
	acvp: "sha2_128s",
	n: 16,
	public_size: 32,
	signature_size: 7856,
);
