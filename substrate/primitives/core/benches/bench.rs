// Copyright (C) Parity Technologies (UK) Ltd.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sp_core::crypto::Pair as _;

fn bench_ed25519(c: &mut Criterion) {
	let mut group = c.benchmark_group("ed25519");

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::ed25519::Pair::generate().0;
		group.bench_function(BenchmarkId::new("signing", format!("{}", msg_size)), |b| {
			b.iter(|| key.sign(&msg))
		});
	}

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::ed25519::Pair::generate().0;
		let sig = key.sign(&msg);
		let public = key.public();
		group.bench_function(BenchmarkId::new("verifying", format!("{}", msg_size)), |b| {
			b.iter(|| sp_core::ed25519::Pair::verify(&sig, &msg, &public))
		});
	}

	group.finish();
}

fn bench_sr25519(c: &mut Criterion) {
	let mut group = c.benchmark_group("sr25519");

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::sr25519::Pair::generate().0;
		group.bench_function(BenchmarkId::new("signing", format!("{}", msg_size)), |b| {
			b.iter(|| key.sign(&msg))
		});
	}

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::sr25519::Pair::generate().0;
		let sig = key.sign(&msg);
		let public = key.public();
		group.bench_function(BenchmarkId::new("verifying", format!("{}", msg_size)), |b| {
			b.iter(|| sp_core::sr25519::Pair::verify(&sig, &msg, &public))
		});
	}

	group.finish();
}

fn bench_ecdsa(c: &mut Criterion) {
	let mut group = c.benchmark_group("ecdsa");

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::ecdsa::Pair::generate().0;
		group.bench_function(BenchmarkId::new("signing", format!("{}", msg_size)), |b| {
			b.iter(|| key.sign(&msg))
		});
	}

	for &msg_size in &[32, 1024, 1024 * 1024] {
		let msg = (0..msg_size).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
		let key = sp_core::ecdsa::Pair::generate().0;
		let sig = key.sign(&msg);
		let public = key.public();
		group.bench_function(BenchmarkId::new("verifying", format!("{}", msg_size)), |b| {
			b.iter(|| sp_core::ecdsa::Pair::verify(&sig, &msg, &public))
		});
	}

	group.finish();
}

/// Key derivation from 64 different seeds, signing and verifying a 64-byte message.
fn bench_consensus_scheme<P: sp_core::crypto::Pair>(c: &mut Criterion, name: &str, seed: &[u8]) {
	let mut group = c.benchmark_group(format!("consensus/{name}"));
	let msg = [7u8; 64];
	let seeds: Vec<Vec<u8>> = (0..64u8).map(|i| seed.iter().map(|b| b ^ i).collect()).collect();
	let mut next = seeds.iter().cycle();
	group.bench_function("key_from_seed", |b| {
		b.iter(|| P::from_seed_slice(next.next().unwrap()).unwrap())
	});
	let key = P::from_seed_slice(seed).unwrap();
	group.bench_function("signing", |b| b.iter(|| key.sign(&msg)));
	let sig = key.sign(&msg);
	let public = key.public();
	group.bench_function("verifying", |b| b.iter(|| P::verify(&sig, &msg, &public)));
	group.finish();
}

fn bench_consensus_schemes(c: &mut Criterion) {
	bench_consensus_scheme::<sp_core::ed25519::Pair>(c, "ed25519", &[7; 32]);
	bench_consensus_scheme::<sp_core::sr25519::Pair>(c, "sr25519", &[7; 32]);
	#[cfg(feature = "ml-dsa-65")]
	bench_consensus_scheme::<sp_core::ml_dsa65::Pair>(c, "ml_dsa65", &[7; 64]);
	#[cfg(feature = "fn-dsa-512")]
	bench_consensus_scheme::<sp_core::fn_dsa512::Pair>(c, "fn_dsa512", &[7; 64]);
	#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
	bench_consensus_scheme::<sp_core::hybrid::ed25519_ml_dsa65::Pair>(
		c,
		"ed25519_ml_dsa65",
		&[7; 64],
	);
	#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
	bench_consensus_scheme::<sp_core::hybrid::ed25519_fn_dsa512::Pair>(
		c,
		"ed25519_fn_dsa512",
		&[7; 64],
	);
}

criterion_group!(benches, bench_ed25519, bench_sr25519, bench_ecdsa,);
criterion_group!(consensus, bench_consensus_schemes);
criterion_main!(benches, consensus);
