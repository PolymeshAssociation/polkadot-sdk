// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for post-quantum and hybrid application crypto.

use sp_application_crypto::RuntimePublic;
use sp_keystore::{testing::MemoryKeystore, KeystoreExt};

macro_rules! runtime_public_tests {
	($module:path, $id:expr) => {{
		use $module as scheme;
		let mut ext = sp_io::TestExternalities::default();
		ext.register_extension(KeystoreExt::new(MemoryKeystore::new()));
		ext.execute_with(|| {
			let key_type = $id;
			let mut public = scheme::Public::generate_pair(key_type, Some(b"//Alice".to_vec()));
			assert_eq!(scheme::Public::all(key_type), vec![public]);
			let signature = public.sign(key_type, &b"msg").expect("key is in the keystore");
			assert!(public.verify(&b"msg", &signature));
			assert!(!public.verify(&b"other", &signature));
			let mut corrupted = signature.clone();
			let bytes: &mut [u8] = corrupted.as_mut();
			if let Some(byte) = bytes.last_mut() {
				*byte ^= 1;
			}
			assert!(!public.verify(&b"msg", &corrupted));
			let pop = public.generate_proof_of_possession(key_type, b"owner").unwrap();
			assert!(public.verify_proof_of_possession(b"owner", &pop));
			assert!(!public.verify_proof_of_possession(b"other", &pop));
		});
	}};
}

#[test]
#[cfg(feature = "ml-dsa-65")]
fn ml_dsa65_runtime_public_works() {
	runtime_public_tests!(sp_application_crypto::ml_dsa65, sp_core::crypto::KeyTypeId(*b"md65"));
}

#[test]
#[cfg(feature = "fn-dsa-512")]
fn fn_dsa512_runtime_public_works() {
	runtime_public_tests!(sp_application_crypto::fn_dsa512, sp_core::crypto::KeyTypeId(*b"fn51"));
}

#[test]
#[cfg(feature = "hybrid-ed25519-ml-dsa-65")]
fn ed25519_ml_dsa65_runtime_public_works() {
	runtime_public_tests!(
		sp_application_crypto::ed25519_ml_dsa65,
		sp_core::crypto::KeyTypeId(*b"em65")
	);
}

#[test]
#[cfg(feature = "hybrid-ed25519-fn-dsa-512")]
fn ed25519_fn_dsa512_runtime_public_works() {
	runtime_public_tests!(
		sp_application_crypto::ed25519_fn_dsa512,
		sp_core::crypto::KeyTypeId(*b"ef51")
	);
}
