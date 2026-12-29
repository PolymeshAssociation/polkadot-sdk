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

//! Signature verification benchmarks, for `frame_system::verify_weights::WeightInfo`.
//!
//! Two benchmark sets with the same benchmarks, so each generates an implementation of the
//! trait: [`host::Pallet`] verifies with the `sp-io` host functions, [`in_runtime::Pallet`]
//! with `sp-core`'s implementations compiled into the runtime (as `sp-runtime`'s
//! `pq-runtime-verify` feature does). Both run in any runtime, whichever verifier it uses, so
//! a runtime can generate both and select with `frame_system::verify_weights::ByVerifier`.
//! Register them under the trait's paths, so `{{pallet}}::WeightInfo` in a weight template
//! names it:
//!
//! ```ignore
//! frame_benchmarking::define_benchmarks!(
//! 	[frame_system::verify_weights::host, frame_system_benchmarking::verify::host::Pallet::<Runtime>]
//! 	[frame_system::verify_weights::in_runtime, frame_system_benchmarking::verify::in_runtime::Pallet::<Runtime>]
//! );
//! ```
//!
//! The post-quantum benchmarks are skipped unless their scheme is enabled.

#![cfg(feature = "runtime-benchmarks")]

macro_rules! verify_benchmarks {
	($(#[$doc:meta])* $name:ident, $in_runtime:literal) => {
		$(#[$doc])*
		// `#[benchmarks]` re-exports its module's items (`use benchmarks::*`), unused here.
		#[allow(unused_imports)]
		pub mod $name {
			use crate::inner::pq;
			use frame_benchmarking::v2::*;
			use frame_system::{Config, Pallet as System};

			pub struct Pallet<T: Config>(System<T>);

			#[benchmarks]
			mod benchmarks {
				use super::*;

				/// Verifying an sr25519 signature (always a host function: the classical
				/// check that the base extrinsic weight covers).
				#[benchmark]
				fn verify_sr25519() -> Result<(), BenchmarkError> {
					let check = pq::verify_sr25519()?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an ML-DSA-44 signature, with hashing its key.
				#[benchmark]
				fn verify_ml_dsa44() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"md44", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an ML-DSA-65 signature, with hashing its key.
				#[benchmark]
				fn verify_ml_dsa65() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"md65", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an ML-DSA-87 signature, with hashing its key.
				#[benchmark]
				fn verify_ml_dsa87() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"md87", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an FN-DSA-512 signature, with hashing its key.
				#[benchmark]
				fn verify_fn_dsa512() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"fn51", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an FN-DSA-1024 signature, with hashing its key.
				#[benchmark]
				fn verify_fn_dsa1024() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"fn1k", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an SLH-DSA-SHA2-128s signature, with hashing its key.
				#[benchmark]
				fn verify_slh_dsa_sha2_128s() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"sh1s", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an SLH-DSA-SHA2-192s signature, with hashing its key.
				#[benchmark]
				fn verify_slh_dsa_sha2_192s() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"sh3s", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				/// Verifying an SLH-DSA-SHA2-256s signature, with hashing its key.
				#[benchmark]
				fn verify_slh_dsa_sha2_256s() -> Result<(), BenchmarkError> {
					let check = pq::verify(*b"sh5s", $in_runtime)?;
					#[block]
					{
						check();
					}
					Ok(())
				}

				impl_benchmark_test_suite!(
					Pallet,
					crate::mock::new_test_ext(),
					crate::mock::Test
				);
			}
		}
	};
}

verify_benchmarks!(
	/// Verifying with the `sp-io` host functions (`frame_system::verify_weights::host`).
	host,
	false
);

verify_benchmarks!(
	/// Verifying in the runtime with `sp-core`'s implementations
	/// (`frame_system::verify_weights::in_runtime`).
	in_runtime,
	true
);
