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
//! key of the block's BABE authority and appends the seal to the proposed header, from
//! [`PqPhase::Shadow`] on. BABE then signs the header including it. [`PqSealBlockImport`] wraps
//! `BabeBlockImport` and moves the seal from the header to the front of `post_digests` so the
//! runtime never sees it. It checks the seal in [`PqPhase::Shadow`], where a failure is logged and
//! counted, and in [`PqPhase::Required`], where it rejects the block. [`SealOverrides`] are
//! node-local exceptions for a chain halted in [`PqPhase::Required`]: reading it as
//! [`PqPhase::Shadow`] (`--pq-seal-override`), and blocks accepted without a valid seal
//! ([`Exemptions`], from the chain spec).

use std::{future::Future, pin::Pin, sync::Arc};

use prometheus_endpoint::{register, CounterVec, Opts, PrometheusError, Registry, U64};
use sc_client_api::HeaderBackend;
use sc_consensus::{BlockCheckParams, BlockImport, BlockImportParams, ImportResult};
use sp_api::{ApiExt, ProvideRuntimeApi};
use sp_application_crypto::AppCrypto;
use sp_consensus::{
	BlockOrigin, Environment, Error as ConsensusError, Proposal, ProposeArgs, Proposer,
};
use sp_consensus_babe::digests::{CompatibleDigestItem, PreDigest};
use sp_consensus_pq_seal::{
	signing_payload, AuthorityId, AuthorityPair, AuthoritySignature, PqPhase, PqSealApi, ENGINE_ID,
	KEY_TYPE,
};
use sp_core::{crypto::ByteArray, Pair, H256};
use sp_keystore::KeystorePtr;
use sp_runtime::{
	traits::{Block as BlockT, Header as HeaderT, UniqueSaturatedInto},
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

/// Blocks accepted without a valid seal in every phase, by number and hash: the chain spec
/// extension `pqSealExemptions`. It lists the blocks a halted chain authored under
/// `--pq-seal-override`. Their parents' state says [`PqPhase::Required`], so they stay invalid
/// under the on-chain rule, and a node that full-syncs later would stop at the first of them.
/// With them listed, the flag can be dropped, so no node is left accepting every unsealed block.
/// An entry matches only on both number and block hash, so it exempts that one block.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Exemptions(pub Vec<(u64, H256)>);

impl Exemptions {
	fn contains(&self, number: u64, hash: &[u8]) -> bool {
		self.0.iter().any(|(n, h)| *n == number && h.as_bytes() == hash)
	}
}

/// Node-local exceptions to the on-chain seal phase. A chain in [`PqPhase::Required`] whose
/// authors cannot seal accepts no block, including the one that would carry root's `set_phase`.
#[derive(Clone, Debug, Default)]
pub struct SealOverrides {
	/// Read [`PqPhase::Required`] as [`PqPhase::Shadow`], and no phase above it. Set during
	/// recovery only. It accepts any unsealed block under [`PqPhase::Required`], which is the
	/// downgrade an attacker holding only sr25519 keys wants.
	pub required_as_shadow: bool,
	/// Blocks accepted without a valid seal.
	pub exemptions: Exemptions,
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
		// Attacker build: every block goes out without a PQ seal, as from a CRQC that holds only
		// the author's sr25519 key. The return comes before the phase check so that `Required`
		// does not stop this node from proposing, and importers must reject the block
		// themselves. It exercises the `missing` path of `verify_seal`.
		if cfg!(feature = "pq-attack-unsealed") {
			return Ok(());
		}
		let pre = babe_pre_digest(header)?;
		let (phase, public) =
			api.seal_key(at, *pre.slot(), pre.authority_index()).map_err(api_error)?;
		if phase == PqPhase::Off {
			return Ok(());
		}
		let unsealed = |reason: String| {
			if phase >= PqPhase::Required {
				Err(ConsensusError::CannotSign(reason))
			} else {
				log::debug!(target: LOG_TARGET, "Block left unsealed: {reason}");
				Ok(())
			}
		};
		let Some(public) = public else {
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
		// Attacker build: the seal keeps its length and decodes, but one flipped byte makes it
		// invalid, so importers reach the signature check (`invalid`, not `missing` or
		// `malformed`). The flip is applied here, after the keystore signs, because the key still
		// has to be present. BABE signs the header after this seal is pushed, so the block fails
		// on the PQ seal alone.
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

/// Outcome of checking a block's PQ seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealCheck {
	Valid,
	Missing,
	NoKey,
	Malformed,
	Invalid,
}

impl SealCheck {
	fn label(self) -> &'static str {
		match self {
			Self::Valid => "valid",
			Self::Missing => "missing",
			Self::NoKey => "no_key",
			Self::Malformed => "malformed",
			Self::Invalid => "invalid",
		}
	}

	fn reason(self, authority_index: u32) -> String {
		match self {
			Self::Valid => "valid PQ seal".into(),
			Self::Missing => "block has no PQ seal".into(),
			Self::NoKey => format!("no PQ seal key for authority {authority_index}"),
			Self::Malformed => "malformed PQ seal".into(),
			Self::Invalid => "invalid PQ seal".into(),
		}
	}
}

/// Prometheus counters of the seal checks of imported blocks.
#[derive(Clone)]
pub struct Metrics {
	checks: CounterVec<U64>,
	failures_by_authority: CounterVec<U64>,
}

impl Metrics {
	pub fn register(registry: &Registry) -> Result<Self, PrometheusError> {
		Ok(Self {
			checks: register(
				CounterVec::new(
					Opts::new("substrate_pq_seal_checks_total", "PQ seal checks, by result"),
					&["result"],
				)?,
				registry,
			)?,
			failures_by_authority: register(
				CounterVec::new(
					Opts::new(
						"substrate_pq_seal_failures_total",
						"Failed PQ seal checks, by BABE authority index",
					),
					&["authority"],
				)?,
				registry,
			)?,
		})
	}

	fn record(&self, check: SealCheck, authority_index: u32) {
		self.checks.with_label_values(&[check.label()]).inc();
		if check != SealCheck::Valid {
			self.failures_by_authority
				.with_label_values(&[&authority_index.to_string()])
				.inc();
		}
	}
}

/// Block import that strips and checks the PQ seal before the inner import.
pub struct PqSealBlockImport<I, C> {
	inner: I,
	client: Arc<C>,
	metrics: Option<Metrics>,
	overrides: Arc<SealOverrides>,
}

impl<I: Clone, C> Clone for PqSealBlockImport<I, C> {
	fn clone(&self) -> Self {
		Self {
			inner: self.inner.clone(),
			client: self.client.clone(),
			metrics: self.metrics.clone(),
			overrides: self.overrides.clone(),
		}
	}
}

impl<I, C> PqSealBlockImport<I, C> {
	pub fn new(
		inner: I,
		client: Arc<C>,
		prometheus_registry: Option<&Registry>,
		overrides: SealOverrides,
	) -> Self {
		let metrics = prometheus_registry.and_then(|registry| {
			Metrics::register(registry)
				.map_err(|e| log::warn!(target: LOG_TARGET, "Failed to register metrics: {e}"))
				.ok()
		});
		if overrides.required_as_shadow {
			log::warn!(
				target: LOG_TARGET,
				"--pq-seal-override: blocks with a missing or invalid PQ seal are accepted in seal \
				 phase Required",
			);
		}
		Self { inner, client, metrics, overrides: Arc::new(overrides) }
	}

	/// Moves the seal to `post_digests` and checks it.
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
		let hash = block.post_hash();
		let last = block.header.digest().logs().last();
		let signature = last.and_then(as_pq_seal).map(<[u8]>::to_vec);
		// The BABE verifier has already moved the BABE seal to `post_digests`. Index 0 puts the PQ
		// seal back before it, the order the author built, so `post_hash` is the block's hash.
		if signature.is_some() {
			let item = block.header.digest_mut().pop().expect("last digest item exists; qed");
			block.post_digests.insert(0, item);
		}
		// This node sealed its own block, and under `Required` its proposer refuses to leave one
		// unsealed.
		if block.origin == BlockOrigin::Own {
			return Ok(());
		}
		let number: u64 = (*block.header.number()).unique_saturated_into();
		if self.overrides.exemptions.contains(number, hash.as_ref()) {
			log::debug!(target: LOG_TARGET, "Block #{number} {hash:?} is exempt from the PQ seal");
			return Ok(());
		}
		verify_seal(
			&*self.client,
			&block.header,
			signature.as_deref(),
			self.metrics.as_ref(),
			self.overrides.required_as_shadow,
		)
	}
}

/// Checks `signature` over `header` (with both seals removed) against the parent's state, by the
/// parent's seal phase: no check under [`PqPhase::Off`], a logged and counted failure under
/// [`PqPhase::Shadow`], an error from [`PqPhase::Required`] on. With `required_as_shadow`,
/// [`PqPhase::Required`] counts as [`PqPhase::Shadow`].
pub fn verify_seal<B, C>(
	client: &C,
	header: &B::Header,
	signature: Option<&[u8]>,
	metrics: Option<&Metrics>,
	required_as_shadow: bool,
) -> Result<(), ConsensusError>
where
	B: BlockT,
	C: ProvideRuntimeApi<B>,
	C::Api: PqSealApi<B>,
{
	let api = client.runtime_api();
	let at = *header.parent_hash();
	// A parent without the API runs a classical runtime: the chain has not added the seal, or
	// this is the first block executed under the runtime that adds it.
	if !api.has_api::<dyn PqSealApi<B>>(at).map_err(api_error)? {
		return Ok(());
	}
	let pre = babe_pre_digest(header)?;
	let authority_index = pre.authority_index();
	let (phase, public) = api.seal_key(at, *pre.slot(), authority_index).map_err(api_error)?;
	if phase == PqPhase::Off {
		return Ok(());
	}
	let check = check_seal(header, signature, public.as_ref());
	if let Some(metrics) = metrics {
		metrics.record(check, authority_index);
	}
	let overridden = required_as_shadow && phase == PqPhase::Required;
	match check {
		SealCheck::Valid => Ok(()),
		failure if phase >= PqPhase::Required && !overridden => {
			Err(ConsensusError::ClientImport(failure.reason(authority_index)))
		},
		failure => {
			log::warn!(
				target: LOG_TARGET,
				"Accepting block {:?} in seal phase {phase:?}{}: {}",
				header.hash(),
				if overridden { " under --pq-seal-override" } else { "" },
				failure.reason(authority_index),
			);
			Ok(())
		},
	}
}

/// Checks `signature` over `header` (with both seals removed) against `public`.
pub fn check_seal<H: HeaderT>(
	header: &H,
	signature: Option<&[u8]>,
	public: Option<&AuthorityId>,
) -> SealCheck {
	let Some(signature) = signature else { return SealCheck::Missing };
	let Some(public) = public else { return SealCheck::NoKey };
	let Ok(signature) = AuthoritySignature::from_slice(signature) else {
		return SealCheck::Malformed;
	};
	if AuthorityPair::verify(&signature, &signing_payload(header.hash().as_ref()), public) {
		SealCheck::Valid
	} else {
		SealCheck::Invalid
	}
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
		phase: PqPhase,
	}

	mock_impl_runtime_apis! {
		impl PqSealApi<Block> for MockApi {
			fn seal_key(
				&self,
				_slot: u64,
				authority_index: u32,
			) -> (PqPhase, Option<AuthorityId>) {
				(self.phase, (authority_index == 0).then(|| self.key.clone()))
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

	fn import(phase: PqPhase) -> PqSealBlockImport<(), TestClient> {
		import_with_registry(phase, None)
	}

	fn import_with_registry(
		phase: PqPhase,
		registry: Option<&Registry>,
	) -> PqSealBlockImport<(), TestClient> {
		import_with(phase, registry, SealOverrides::default())
	}

	fn import_with(
		phase: PqPhase,
		registry: Option<&Registry>,
		overrides: SealOverrides,
	) -> PqSealBlockImport<(), TestClient> {
		PqSealBlockImport::new(
			(),
			Arc::new(TestClient(MockApi { key: pair("Alice").public(), phase })),
			registry,
			overrides,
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
		import(PqPhase::Required).process(&mut block).unwrap();
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
	}

	#[test]
	fn primary_claim_with_wrong_seal_is_rejected() {
		let mut header = primary_header(0);
		let sig = pair("Bob").sign(&signing_payload(header.hash().as_ref()));
		header.digest_mut().push(DigestItem::Seal(ENGINE_ID, sig.to_raw_vec()));
		let mut block = BlockImportParams::new(BlockOrigin::NetworkBroadcast, header);
		assert!(import(PqPhase::Required).process(&mut block).is_err());
	}

	#[test]
	fn valid_seal_moves_to_post_digests() {
		let mut block = verified_block(Some(&pair("Alice")), 0);
		let hash = block.post_hash();
		import(PqPhase::Required).process(&mut block).unwrap();
		assert_eq!(block.header, unsealed_header(0));
		assert_eq!(block.post_digests.len(), 2);
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
		assert_eq!(block.post_header().hash(), hash);
	}

	#[test]
	fn wrong_key_is_rejected_when_required() {
		let mut block = verified_block(Some(&pair("Bob")), 0);
		assert!(import(PqPhase::Required).process(&mut block).is_err());
	}

	#[test]
	fn unknown_authority_is_rejected_when_required() {
		let mut block = verified_block(Some(&pair("Alice")), 1);
		assert!(import(PqPhase::Required).process(&mut block).is_err());
	}

	#[test]
	fn missing_seal_is_rejected_only_when_required() {
		assert!(import(PqPhase::Required).process(&mut verified_block(None, 0)).is_err());
		for phase in [PqPhase::Off, PqPhase::Shadow] {
			let mut block = verified_block(None, 0);
			import(phase).process(&mut block).unwrap();
			assert_eq!(block.post_digests, vec![babe_seal()]);
		}
	}

	#[test]
	fn invalid_seal_is_accepted_and_counted_in_shadow() {
		let registry = Registry::new();
		let import = import_with_registry(PqPhase::Shadow, Some(&registry));
		for (signer, index) in [(pair("Bob"), 0), (pair("Alice"), 1), (pair("Alice"), 0)] {
			let mut block = verified_block(Some(&signer), index);
			import.process(&mut block).unwrap();
			assert_eq!(block.header, unsealed_header(index));
			assert!(as_pq_seal(&block.post_digests[0]).is_some());
		}
		let metrics = import.metrics.as_ref().unwrap();
		let checks = |result: &str| metrics.checks.with_label_values(&[result]).get();
		assert_eq!((checks("valid"), checks("invalid"), checks("no_key")), (1, 1, 1));
		let failures =
			|index: &str| metrics.failures_by_authority.with_label_values(&[index]).get();
		assert_eq!((failures("0"), failures("1")), (1, 1));
	}

	#[test]
	fn override_accepts_and_counts_invalid_seals_when_required() {
		let registry = Registry::new();
		let overrides = SealOverrides { required_as_shadow: true, ..Default::default() };
		let import = import_with(PqPhase::Required, Some(&registry), overrides);
		let mut block = verified_block(Some(&pair("Bob")), 0);
		import.process(&mut block).unwrap();
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
		import.process(&mut verified_block(None, 0)).unwrap();
		let metrics = import.metrics.as_ref().unwrap();
		let checks = |result: &str| metrics.checks.with_label_values(&[result]).get();
		assert_eq!((checks("invalid"), checks("missing")), (1, 1));
	}

	#[test]
	fn exempt_blocks_are_accepted_without_a_seal_when_required() {
		let exempt = verified_block(Some(&pair("Bob")), 0);
		let unsealed = verified_block(None, 0);
		let overrides = SealOverrides {
			required_as_shadow: false,
			exemptions: Exemptions(vec![
				(1, H256::from_slice(exempt.post_hash().as_ref())),
				// Another number with the same hash does not exempt it.
				(2, H256::from_slice(unsealed.post_hash().as_ref())),
			]),
		};
		let import = import_with(PqPhase::Required, None, overrides);
		let mut block = exempt;
		import.process(&mut block).unwrap();
		assert_eq!(block.header, unsealed_header(0));
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
		assert!(import.process(&mut { unsealed }).is_err());
		assert!(import.process(&mut verified_block(Some(&pair("Charlie")), 0)).is_err());
	}

	#[test]
	fn exemptions_read_from_chain_spec_json() {
		let json = r#"[[7, "0x0101010101010101010101010101010101010101010101010101010101010101"]]"#;
		let exemptions: Exemptions = serde_json::from_str(json).unwrap();
		assert_eq!(exemptions, Exemptions(vec![(7, H256::repeat_byte(1))]));
	}

	#[test]
	fn present_seal_is_stripped_unchecked_when_off() {
		let mut block = verified_block(Some(&pair("Bob")), 0);
		let hash = block.post_hash();
		import(PqPhase::Off).process(&mut block).unwrap();
		assert_eq!(block.header, unsealed_header(0));
		assert!(as_pq_seal(&block.post_digests[0]).is_some());
		assert_eq!(block.post_header().hash(), hash);
	}

	#[test]
	fn own_blocks_are_not_verified() {
		let mut block = verified_block(Some(&pair("Bob")), 0);
		block.origin = BlockOrigin::Own;
		import(PqPhase::Required).process(&mut block).unwrap();
		assert_eq!(block.post_digests.len(), 2);
	}

	#[test]
	fn babe_unverified_blocks_pass_through() {
		let header = verified_block(Some(&pair("Bob")), 0).header;
		let mut block = BlockImportParams::<Block>::new(BlockOrigin::WarpSync, header.clone());
		import(PqPhase::Required).process(&mut block).unwrap();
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
		assert!(import(PqPhase::Required).process(&mut block).is_err());
	}
}
