// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Size of GRANDPA catch-up messages against the notification limit.

use codec::Encode;
use sc_consensus_grandpa::{AuthorityId, MAX_CATCH_UP_VOTERS, MAX_NOTIFICATION_SIZE};
use sp_consensus_grandpa::AuthoritySignature;
use sp_core::{crypto::ByteArray, H256};

/// Encoded size of a catch-up gossip message with `votes` prevotes and `votes` precommits: the
/// `CatchUp` plus the message tag and set id.
fn catch_up_size(votes: usize) -> u64 {
	let signature = AuthoritySignature::from_slice(&vec![0; AuthoritySignature::LEN]).unwrap();
	let id = AuthorityId::from_slice(&vec![0; AuthorityId::LEN]).unwrap();
	let (hash, number) = (H256::repeat_byte(1), u64::MAX);
	let prevote = finality_grandpa::SignedPrevote {
		prevote: finality_grandpa::Prevote::new(hash, number),
		signature: signature.clone(),
		id: id.clone(),
	};
	let precommit = finality_grandpa::SignedPrecommit {
		precommit: finality_grandpa::Precommit::new(hash, number),
		signature,
		id,
	};
	let catch_up = finality_grandpa::CatchUp {
		round_number: u64::MAX,
		prevotes: vec![prevote; votes],
		precommits: vec![precommit; votes],
		base_hash: hash,
		base_number: number,
	};
	(catch_up.encoded_size() + 1 + 8) as u64
}

#[test]
fn catch_up_with_equivocations_fits_notification_limit() {
	let size = catch_up_size(2 * MAX_CATCH_UP_VOTERS);
	assert!(size <= MAX_NOTIFICATION_SIZE, "{size} > {MAX_NOTIFICATION_SIZE}");
}

#[test]
fn classical_limit_is_one_mib() {
	if AuthorityId::LEN == 32 {
		assert_eq!(MAX_NOTIFICATION_SIZE, 1024 * 1024);
	}
}

#[test]
fn hybrid_catch_up_of_100_voters_exceeds_one_mib() {
	if AuthorityId::LEN > 32 && AuthoritySignature::LEN > 3000 {
		assert!(catch_up_size(100) > 1024 * 1024);
	}
}
