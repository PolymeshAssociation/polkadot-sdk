// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `Keystore::sign_with` per scheme, which loads the key pair from its phrase on every call.

use criterion::{criterion_group, criterion_main, Criterion};
use sc_keystore::LocalKeystore;
#[cfg(feature = "fn-dsa-512")]
use sp_core::fn_dsa512;
#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
use sp_core::hybrid::ed25519_fn_dsa512;
#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
use sp_core::hybrid::ed25519_ml_dsa65;
#[cfg(feature = "ml-dsa-65")]
use sp_core::ml_dsa65;
use sp_core::{
	crypto::{ByteArray, CryptoTypeId, KeyTypeId, DEV_PHRASE},
	ed25519,
};
use sp_keystore::Keystore;

const KEY_TYPE: KeyTypeId = KeyTypeId(*b"test");

fn bench_sign_with(c: &mut Criterion) {
	let mut group = c.benchmark_group("keystore/sign_with");
	let store = LocalKeystore::in_memory();
	let msg = [7u8; 64];
	let keys: Vec<(&str, CryptoTypeId, Vec<u8>)> = vec![
		(
			"ed25519",
			ed25519::CRYPTO_ID,
			store.ed25519_generate_new(KEY_TYPE, Some(DEV_PHRASE)).unwrap().to_raw_vec(),
		),
		#[cfg(feature = "ml-dsa-65")]
		(
			"ml_dsa65",
			ml_dsa65::CRYPTO_ID,
			store.ml_dsa65_generate_new(KEY_TYPE, Some(DEV_PHRASE)).unwrap().to_raw_vec(),
		),
		#[cfg(feature = "fn-dsa-512")]
		(
			"fn_dsa512",
			fn_dsa512::CRYPTO_ID,
			store.fn_dsa512_generate_new(KEY_TYPE, Some(DEV_PHRASE)).unwrap().to_raw_vec(),
		),
		#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
		(
			"ed25519_ml_dsa65",
			ed25519_ml_dsa65::CRYPTO_ID,
			store
				.ed25519_ml_dsa65_generate_new(KEY_TYPE, Some(DEV_PHRASE))
				.unwrap()
				.to_raw_vec(),
		),
		#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
		(
			"ed25519_fn_dsa512",
			ed25519_fn_dsa512::CRYPTO_ID,
			store
				.ed25519_fn_dsa512_generate_new(KEY_TYPE, Some(DEV_PHRASE))
				.unwrap()
				.to_raw_vec(),
		),
	];
	for (name, id, public) in keys {
		group.bench_function(name, |b| {
			b.iter(|| store.sign_with(KEY_TYPE, id, &public, &msg).unwrap().unwrap())
		});
	}
	group.finish();
}

criterion_group!(benches, bench_sign_with);
criterion_main!(benches);
