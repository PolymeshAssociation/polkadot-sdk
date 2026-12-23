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

//! Post-quantum block seal: a `DigestItem::Seal(pqsl, sig)` placed before the BABE seal.
//!
//! [`PqSealProposerFactory`] signs [`signing_payload`] of the pre-seal header hash with the seal
//! key of the block's BABE authority and appends the seal to the proposed header. BABE then signs
//! the header including it. [`PqSealBlockImport`] wraps `BabeBlockImport`, verifies the seal and
//! moves it from the header to the front of `post_digests` so the runtime never sees it.

use std::{future::Future, pin::Pin, sync::Arc};

use sc_client_api::HeaderBackend;
use sc_consensus::{BlockCheckParams, BlockImport, BlockImportParams, ImportResult};
use sp_api::{ApiExt, ProvideRuntimeApi};
use sp_application_crypto::AppCrypto;
use sp_consensus::{
	BlockOrigin, Environment, Error as ConsensusError, Proposal, ProposeArgs, Proposer,
};
use sp_consensus_babe::digests::{CompatibleDigestItem, PreDigest};
use sp_consensus_pq_seal::{
	signing_payload, AuthorityId, AuthorityPair, AuthoritySignature, PqSealApi, ENGINE_ID, KEY_TYPE,
};
use sp_core::{crypto::ByteArray, Pair};
use sp_keystore::KeystorePtr;
use sp_runtime::{
	traits::{Block as BlockT, Header as HeaderT},
	DigestItem,
};

const LOG_TARGET: &str = "pq-seal";

fn babe_pre_digest<H: HeaderT>(header: &H) -> Result<PreDigest, ConsensusError> {
	header
		.digest()
		.logs()
		.iter()
		.find_map(|log| log.as_babe_pre_digest())
		.ok_or_else(|| ConsensusError::ClientImport("no BABE pre-digest".into()))
}

fn api_error(e: sp_api::ApiError) -> ConsensusError {
	ConsensusError::ClientImport(format!("PqSealApi: {e}"))
}

/// The seal in `log`, if it is one.
pub fn as_pq_seal(log: &DigestItem) -> Option<&[u8]> {
	match log {
		DigestItem::Seal(id, sig) if *id == ENGINE_ID => Some(sig),
		_ => None,
	}
}

/// Wraps a proposer factory so that its blocks carry a PQ seal.
pub struct PqSealProposerFactory<E, C> {
	inner: E,
	client: Arc<C>,
	keystore: KeystorePtr,
}

impl<E, C> PqSealProposerFactory<E, C> {
	pub fn new(inner: E, client: Arc<C>, keystore: KeystorePtr) -> Self {
		Self { inner, client, keystore }
	}
}

impl<B, E, C> Environment<B> for PqSealProposerFactory<E, C>
where
	B: BlockT,
	E: Environment<B>,
	E::CreateProposer: Send,
	E::Proposer: Send,
	C: ProvideRuntimeApi<B> + Send + Sync + 'static,
	C::Api: PqSealApi<B>,
{
	type Proposer = PqSealProposer<B, E::Proposer, C>;
	type CreateProposer =
		Pin<Box<dyn Future<Output = Result<Self::Proposer, Self::Error>> + Send + 'static>>;
	type Error = E::Error;

	fn init(&mut self, parent_header: &B::Header) -> Self::CreateProposer {
		let inner = self.inner.init(parent_header);
		let client = self.client.clone();
		let keystore = self.keystore.clone();
		let parent_hash = parent_header.hash();
		Box::pin(async move {
			Ok(PqSealProposer { inner: inner.await?, client, keystore, parent_hash })
		})
	}
}

/// A proposer whose blocks carry a PQ seal.
pub struct PqSealProposer<B: BlockT, P, C> {
	inner: P,
	client: Arc<C>,
	keystore: KeystorePtr,
	parent_hash: B::Hash,
}

impl<B, P, C> PqSealProposer<B, P, C>
where
	B: BlockT,
	C: ProvideRuntimeApi<B>,
	C::Api: PqSealApi<B>,
{
	fn seal(&self, header: &mut B::Header) -> Result<(), ConsensusError> {
		let api = self.client.runtime_api();
		let at = self.parent_hash;
		if !api.has_api::<dyn PqSealApi<B>>(at).map_err(api_error)? {
			return Ok(());
		}
		if cfg!(feature = "pq-attack-unsealed") {
			return Ok(());
		}
		let required = api.seal_required(at).map_err(api_error)?;
		let pre = babe_pre_digest(header)?;
		let unsealed = |reason: String| {
			if required {
				Err(ConsensusError::CannotSign(reason))
			} else {
				log::debug!(target: LOG_TARGET, "Block left unsealed: {reason}");
				Ok(())
			}
		};
		let Some(public) =
			api.seal_key(at, *pre.slot(), pre.authority_index()).map_err(api_error)?
		else {
			return unsealed(format!("no seal key for authority {}", pre.authority_index()));
		};
		let payload = signing_payload(header.hash().as_ref());
		let signature = self
			.keystore
			.sign_with(KEY_TYPE, AuthorityId::CRYPTO_ID, public.as_ref(), &payload)
			.map_err(|e| ConsensusError::CannotSign(e.to_string()))?;
		let Some(signature) = signature else {
			return unsealed(format!("seal key {public:?} not in the keystore"));
		};
		// Well-formed but invalid: exercises the verifier's signature check, not just the "seal
		// missing" path.
		#[cfg(feature = "pq-attack")]
		let signature = {
			let mut signature = signature;
			if let Some(byte) = signature.last_mut() {
				*byte ^= 1;
			}
			signature
		};
		header.digest_mut().push(DigestItem::Seal(ENGINE_ID, signature));
		Ok(())
	}
}

impl<B, P, C> Proposer<B> for PqSealProposer<B, P, C>
where
	B: BlockT,
	P: Proposer<B> + Send + 'static,
	P::Proposal: Send,
	C: ProvideRuntimeApi<B> + Send + Sync + 'static,
	C::Api: PqSealApi<B>,
{
	type Error = P::Error;
	type Proposal =
		Pin<Box<dyn Future<Output = Result<Proposal<B>, Self::Error>> + Send + 'static>>;

	fn propose(self, args: ProposeArgs<B>) -> Self::Proposal {
		let PqSealProposer { inner, client, keystore, parent_hash } = self;
		let proposal = inner.propose(args);
		Box::pin(async move {
			let Proposal { block, storage_changes } = proposal.await?;
			let (mut header, body) = block.deconstruct();
			let sealer = PqSealProposer::<B, (), C> { inner: (), client, keystore, parent_hash };
			sealer.seal(&mut header)?;
			Ok(Proposal { block: B::new(header, body), storage_changes })
		})
	}
}

/// Block import that strips and verifies the PQ seal before the inner import.
pub struct PqSealBlockImport<I, C> {
	inner: I,
	client: Arc<C>,
}

impl<I: Clone, C> Clone for PqSealBlockImport<I, C> {
	fn clone(&self) -> Self {
		Self { inner: self.inner.clone(), client: self.client.clone() }
	}
}

impl<I, C> PqSealBlockImport<I, C> {
	pub fn new(inner: I, client: Arc<C>) -> Self {
		Self { inner, client }
	}

	/// Moves the seal to `post_digests` and verifies it.
	fn process<B>(&self, block: &mut BlockImportParams<B>) -> Result<(), ConsensusError>
	where
		B: BlockT,
		C: ProvideRuntimeApi<B> + HeaderBackend<B>,
		C::Api: PqSealApi<B>,
	{
		// Skip under the same conditions as BABE's verifier. A leftover BABE seal in the header
		// is not sufficient: an attacker can prepend one to bypass the PQ check.
		if block.origin == BlockOrigin::WarpSync || block.with_state() || {
			let number = *block.header.number();
			self.client
				.info()
				.block_gap
				.map_or(false, |gap| gap.start <= number && number <= gap.end)
		} {
			return Ok(());
		}
		let last = block.header.digest().logs().last();
		let signature = last.and_then(as_pq_seal).map(<[u8]>::to_vec);
		if signature.is_some() {
			let item = block.header.digest_mut().pop().expect("last digest item exists; qed");
			block.post_digests.insert(0, item);
		}
		if block.origin == BlockOrigin::Own {
			return Ok(());
		}
		verify_seal(&*self.client, &block.header, signature.as_deref())
	}
}

/// Verifies `signature` over `header` (with both seals removed) against the parent's state.
pub fn verify_seal<B, C>(
	client: &C,
	header: &B::Header,
	signature: Option<&[u8]>,
) -> Result<(), ConsensusError>
where
	B: BlockT,
	C: ProvideRuntimeApi<B>,
	C::Api: PqSealApi<B>,
{
	let api = client.runtime_api();
	let at = *header.parent_hash();
	if !api.has_api::<dyn PqSealApi<B>>(at).map_err(api_error)? {
		return Ok(());
	}
	let Some(signature) = signature else {
		return if api.seal_required(at).map_err(api_error)? {
			Err(ConsensusError::ClientImport("block has no PQ seal".into()))
		} else {
			Ok(())
		};
	};
	let pre = babe_pre_digest(header)?;
	let public = api
		.seal_key(at, *pre.slot(), pre.authority_index())
		.map_err(api_error)?
		.ok_or_else(|| {
			ConsensusError::ClientImport(format!(
				"no PQ seal key for authority {}",
				pre.authority_index()
			))
		})?;
	let signature = AuthoritySignature::from_slice(signature)
		.map_err(|_| ConsensusError::ClientImport("malformed PQ seal".into()))?;
	let payload = signing_payload(header.hash().as_ref());
	if !AuthorityPair::verify(&signature, &payload, &public) {
		return Err(ConsensusError::ClientImport("invalid PQ seal".into()));
	}
	Ok(())
}

#[async_trait::async_trait]
impl<B, I, C> BlockImport<B> for PqSealBlockImport<I, C>
where
	B: BlockT,
	I: BlockImport<B> + Send + Sync,
	I::Error: Into<ConsensusError>,
	C: ProvideRuntimeApi<B> + HeaderBackend<B> + Send + Sync,
	C::Api: PqSealApi<B>,
{
	type Error = ConsensusError;

	async fn check_block(&self, block: BlockCheckParams<B>) -> Result<ImportResult, Self::Error> {
		self.inner.check_block(block).await.map_err(Into::into)
	}

	async fn import_block(
		&self,
		mut block: BlockImportParams<B>,
	) -> Result<ImportResult, Self::Error> {
		self.process(&mut block)?;
		self.inner.import_block(block).await.map_err(Into::into)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use sp_api::{mock_impl_runtime_apis, ApiRef};
	use sp_consensus_babe::digests::{PrimaryPreDigest, SecondaryPlainPreDigest};
	use sp_core::sr25519::{self, vrf::VrfTranscript};
	use sp_runtime::{generic, traits::BlakeTwo256, Digest, OpaqueExtrinsic};

	type Header = generic::Header<u64, BlakeTwo256>;
	type Block = generic::Block<Header, OpaqueExtrinsic>;

	#[derive(Clone)]
	struct MockApi {
		key: AuthorityId,
		required: bool,
	}

	mock_impl_runtime_apis! {
		impl PqSealApi<Block> for MockApi {
			fn seal_key(&self, _slot: u64, authority_index: u32) -> Option<AuthorityId> {
				(authority_index == 0).then(|| self.key.clone())
			}

			fn seal_required(&self) -> bool {
				self.required
			}
		}
	}

	struct TestClient(MockApi);

	impl ProvideRuntimeApi<Block> for TestClient {
		type Api = MockApi;

		fn runtime_api(&self) -> ApiRef<'_, Self::Api> {
			self.0.clone().into()
		}
	}

	impl HeaderBackend<Block> for TestClient {
		fn header(
			&self,
			_hash: <Block as BlockT>::Hash,
		) -> Result<Option<Header>, sp_blockchain::Error> {
			Ok(None)
		}

		fn info(&self) -> sp_blockchain::Info<Block> {
			sp_blockchain::Info {
				best_hash: Default::default(),
				best_number: 0,
				genesis_hash: Default::default(),
				finalized_hash: Default::default(),
				finalized_number: 0,
				finalized_state: None,
				number_leaves: 0,
				block_gap: None,
			}
		}

		fn status(
			&self,
			_hash: <Block as BlockT>::Hash,
		) -> Result<sp_blockchain::BlockStatus, sp_blockchain::Error> {
			Ok(sp_blockchain::BlockStatus::Unknown)
		}

		fn number(
			&self,
			_hash: <Block as BlockT>::Hash,
		) -> Result<Option<u64>, sp_blockchain::Error> {
			Ok(None)
		}

		fn hash(
			&self,
			_number: u64,
		) -> Result<Option<<Block as BlockT>::Hash>, sp_blockchain::Error> {
			Ok(None)
		}
	}

	fn pair(seed: &str) -> AuthorityPair {
		AuthorityPair::from_string(&format!("//{seed}"), None).unwrap()
	}

	fn import(required: bool) -> PqSealBlockImport<(), TestClient> {
		PqSealBlockImport::new(
			(),
			Arc::new(TestClient(MockApi { key: pair("Alice").public(), required })),
		)
	}

	fn babe_seal() -> DigestItem {
		DigestItem::Seal(sp_consensus_babe::BABE_ENGINE_ID, vec![0; 64])
	}

	fn unsealed_header(authority_index: u32) -> Header {
		let pre =
			PreDigest::SecondaryPlain(SecondaryPlainPreDigest { authority_index, slot: 10.into() });
		let digest =
			Digest { logs: vec![<DigestItem as CompatibleDigestItem>::babe_pre_digest(pre)] };
		Header::new(1, Default::default(), Default::default(), [7; 32].into(), digest)
	}

	/// A header claiming a primary slot. The wrapper reads `authority_index` and `slot` but does
	/// not check the VRF; a well-formed signature is enough to exercise that path.
	fn primary_header(authority_index: u32) -> Header {
		let pair = sr25519::Pair::from_seed(&[1u8; 32]);
		let data = VrfTranscript::new(b"test", &[(b"slot", &10u64.to_le_bytes())]).into_sign_data();
		let pre = PreDigest::Primary(PrimaryPreDigest {
			authority_index,
			slot: 10.into(),
			vrf_signature: sp_core::crypto::VrfSecret::vrf_sign(&pair, &data),
		});
		let digest =
			Digest { logs: vec![<DigestItem as CompatibleDigestItem>::babe_pre_digest(pre)] };
		Header::new(1, Default::default(), Default::default(), [7; 32].into(), digest)
	}

	/// A block as `BabeVerifier` hands it to the block import, sealed by `signer`.
	fn verified_block(
		signer: Option<&AuthorityPair>,
		authority_index: u32,
	) -> BlockImportParams<Block> {
		let mut header = unsealed_header(authority_index);
		if let Some(signer) = signer {
			let sig = signer.sign(&signing_payload(header.hash().as_ref()));
			header.digest_mut().push(DigestItem::Seal(ENGINE_ID, sig.to_raw_vec()));
		}
		let mut full = header.clone();
		full.digest_mut().push(babe_seal());
		let mut block = BlockImportParams::new(BlockOrigin::NetworkBroadcast, header);
		block.post_digests.push(babe_seal());
		block.post_hash = Some(full.hash());
		block
	}

	#[test]
	fn primary_claim_with_valid_seal_is_accepted() {
		let mut header = primary_header(0);
		let sig = pair("Alice").sign(&signing_payload(header.hash().as_ref()));
		header.digest_mut().push(DigestItem::Seal(ENGINE_ID, sig.to_raw_vec()));
		let mut block = BlockImportParams::new(BlockOrigin::NetworkBroadcast, header);
		import(true).process(&mut block).unwrap();
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
	}

	#[test]
	fn primary_claim_with_wrong_seal_is_rejected() {
		let mut header = primary_header(0);
		let sig = pair("Bob").sign(&signing_payload(header.hash().as_ref()));
		header.digest_mut().push(DigestItem::Seal(ENGINE_ID, sig.to_raw_vec()));
		let mut block = BlockImportParams::new(BlockOrigin::NetworkBroadcast, header);
		assert!(import(true).process(&mut block).is_err());
	}

	#[test]
	fn valid_seal_moves_to_post_digests() {
		let mut block = verified_block(Some(&pair("Alice")), 0);
		let hash = block.post_hash();
		import(true).process(&mut block).unwrap();
		assert_eq!(block.header, unsealed_header(0));
		assert_eq!(block.post_digests.len(), 2);
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
		assert_eq!(block.post_header().hash(), hash);
	}

	#[test]
	fn wrong_key_is_rejected() {
		let mut block = verified_block(Some(&pair("Bob")), 0);
		assert!(import(false).process(&mut block).is_err());
	}

	#[test]
	fn unknown_authority_is_rejected() {
		let mut block = verified_block(Some(&pair("Alice")), 1);
		assert!(import(false).process(&mut block).is_err());
	}

	#[test]
	fn missing_seal_needs_seal_not_required() {
		assert!(import(true).process(&mut verified_block(None, 0)).is_err());
		let mut block = verified_block(None, 0);
		import(false).process(&mut block).unwrap();
		assert_eq!(block.post_digests, vec![babe_seal()]);
	}

	#[test]
	fn own_blocks_are_not_verified() {
		let mut block = verified_block(Some(&pair("Bob")), 0);
		block.origin = BlockOrigin::Own;
		import(true).process(&mut block).unwrap();
		assert_eq!(block.post_digests.len(), 2);
	}

	#[test]
	fn babe_unverified_blocks_pass_through() {
		let header = verified_block(Some(&pair("Bob")), 0).header;
		let mut block = BlockImportParams::<Block>::new(BlockOrigin::WarpSync, header.clone());
		import(true).process(&mut block).unwrap();
		assert_eq!(block.header, header);
		assert!(block.post_digests.is_empty());
	}

	#[test]
	fn extra_babe_seal_does_not_bypass_the_pq_check() {
		// Attacker shape: no PQ seal at all, a fake BABE seal, then the real one. The wrapper
		// must not treat the trailing BABE seal as "BABE skipped verification" and skip the check.
		let mut header = unsealed_header(0);
		header.digest_mut().logs.push(babe_seal());
		header.digest_mut().logs.push(babe_seal());
		let mut block = BlockImportParams::new(BlockOrigin::NetworkBroadcast, header);
		assert!(import(true).process(&mut block).is_err());
	}
}
