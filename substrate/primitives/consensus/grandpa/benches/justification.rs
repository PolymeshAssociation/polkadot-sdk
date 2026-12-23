// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Signature verification of the precommits in a justification for `n` authorities.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sp_consensus_grandpa::{check_message_signature, localized_payload, AuthorityPair};
use sp_core::{crypto::Pair, H256};

fn bench_justification_signatures(c: &mut Criterion) {
	let mut group = c.benchmark_group("grandpa/justification_signatures");
	group.sample_size(20);
	let message = finality_grandpa::Message::Precommit(finality_grandpa::Precommit {
		target_hash: H256::repeat_byte(1),
		target_number: 10u64,
	});
	let payload = localized_payload(1, 0, &message);
	for n in [4u32, 16, 50, 100] {
		let threshold = n - (n - 1) / 3;
		let signed: Vec<_> = (0..threshold)
			.map(|i| {
				let pair = AuthorityPair::from_string(&format!("//V{i}"), None).unwrap();
				(pair.public(), pair.sign(&payload))
			})
			.collect();
		group.bench_with_input(BenchmarkId::from_parameter(n), &signed, |b, signed| {
			b.iter(|| {
				for (id, signature) in signed {
					assert!(check_message_signature(&message, id, signature, 1, 0).is_valid());
				}
			})
		});
	}
	group.finish();
}

criterion_group!(benches, bench_justification_signatures);
criterion_main!(benches);
