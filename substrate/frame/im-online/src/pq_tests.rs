// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Heartbeat validation with a post-quantum authority key.

use crate::{pq_mock::*, Call, Heartbeat};
use codec::{Decode, Encode};
use frame_support::pallet_prelude::ValidateUnsigned;
use sp_application_crypto::RuntimeAppPublic;
use sp_runtime::transaction_validity::TransactionSource;

#[test]
fn pq_heartbeat_with_valid_signature_passes_validate_unsigned() {
	new_test_ext().execute_with(|| {
		let mut key = PqAuthorityId::generate_pair(None);
		let public = key.clone();
		ImOnline::set_keys(vec![public]);
		let heartbeat =
			Heartbeat { block_number: 1, session_index: 0, authority_index: 0, validators_len: 1 };
		let signature = key.sign(&heartbeat.encode()).unwrap();
		let call = Call::<Runtime>::heartbeat { heartbeat, signature: Box::new(signature) };
		assert!(ImOnline::validate_unsigned(TransactionSource::Local, &call).is_ok());

		let mut bad = call;
		if let Call::heartbeat { signature, .. } = &mut bad {
			let mut raw = signature.as_ref().to_vec();
			*raw.last_mut().unwrap() ^= 1;
			*signature = Box::new(Decode::decode(&mut &raw[..]).unwrap());
		}
		assert!(ImOnline::validate_unsigned(TransactionSource::Local, &bad).is_err());
	});
}
