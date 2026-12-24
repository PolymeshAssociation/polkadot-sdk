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

//! Switch from ed25519 to hybrid GRANDPA keys: bootstrap set, aux schema 4, forced change with
//! the runtime set id.

use super::*;
use crate::{
	authorities::AuthoritySetChanges,
	aux_schema::{load_authorities, load_persistent},
	communication::grandpa_protocol_name,
	environment::VoterSetState,
};
use codec::Encode;
use parking_lot::Mutex;
use sc_block_builder::BlockBuilderBuilder;
use sc_consensus::{
	BlockImport, BlockImportParams, BoxJustificationImport, ForkChoiceStrategy, ImportResult,
	LongestChain,
};
use sc_network::config::Role;
use sc_network_test::{
	Block, BlockImportAdapter, FullPeerConfig, Hash, PassThroughVerifier, Peer, PeersClient,
	PeersFullClient, TestNetFactory,
};
use sc_transaction_pool_api::RejectAllTxPool;
use sp_consensus::BlockOrigin;
use sp_consensus_grandpa::{AuthorityPair, ConsensusLog, GRANDPA_ENGINE_ID, GRANDPA_PQ};
use sp_core::{Pair as _, H256};
use sp_keystore::{testing::MemoryKeystore, Keystore, KeystorePtr};
use sp_runtime::{generic::DigestItem, traits::Header as _, Justifications};
use std::pin::Pin;
use substrate_test_runtime_client::{runtime::BlockNumber, BlockBuilderExt};

type TestLinkHalf =
	LinkHalf<Block, PeersFullClient, LongestChain<substrate_test_runtime_client::Backend, Block>>;
type PeerData = Mutex<Option<TestLinkHalf>>;
type GrandpaPeer = Peer<PeerData, GrandpaBlockImport>;
type GrandpaBlockImport = crate::GrandpaBlockImport<
	substrate_test_runtime_client::Backend,
	Block,
	PeersFullClient,
	LongestChain<substrate_test_runtime_client::Backend, Block>,
>;

const NAMES: [&str; 4] = ["Alice", "Bob", "Charlie", "Dave"];

fn pair(name: &str) -> AuthorityPair {
	AuthorityPair::from_string(&format!("//{name}"), None).unwrap()
}

fn make_ids(names: &[&str]) -> AuthorityList {
	names.iter().map(|name| (pair(name).public(), 1)).collect()
}

/// An ed25519 authority list as the runtime encodes it before the switch.
fn classical_list(n: u8) -> Vec<([u8; 32], u64)> {
	(1..=n).map(|i| ([i; 32], 1)).collect()
}

/// Genesis provider that decodes `genesis_raw`. Block import reads `current_set_id` from the test
/// runtime, which returns 0.
#[derive(Clone)]
struct TestApi {
	genesis_raw: Vec<u8>,
}

impl TestApi {
	fn classical() -> Self {
		TestApi { genesis_raw: classical_list(3).encode() }
	}
}

impl Default for TestApi {
	fn default() -> Self {
		Self::classical()
	}
}

impl GenesisAuthoritySetProvider<Block> for TestApi {
	fn get(&self) -> sp_blockchain::Result<AuthorityList> {
		decode_genesis_authorities(&self.genesis_raw)
	}
}

#[derive(Default)]
struct GrandpaTestNet {
	peers: Vec<GrandpaPeer>,
	test_config: TestApi,
}

impl GrandpaTestNet {
	fn new(test_config: TestApi, n_authority: usize) -> Self {
		let mut net = GrandpaTestNet { peers: Vec::with_capacity(n_authority), test_config };
		for _ in 0..n_authority {
			net.add_full_peer_with_config(FullPeerConfig {
				notifications_protocols: vec![grandpa_protocol_name::NAME.into()],
				is_authority: true,
				..Default::default()
			});
		}
		net
	}
}

impl TestNetFactory for GrandpaTestNet {
	type Verifier = PassThroughVerifier;
	type PeerData = PeerData;
	type BlockImport = GrandpaBlockImport;

	fn add_full_peer(&mut self) {
		self.add_full_peer_with_config(FullPeerConfig {
			notifications_protocols: vec![grandpa_protocol_name::NAME.into()],
			is_authority: false,
			..Default::default()
		})
	}

	fn make_verifier(&self, _client: PeersClient, _: &PeerData) -> Self::Verifier {
		PassThroughVerifier::new(false)
	}

	fn make_block_import(
		&self,
		client: PeersClient,
	) -> (BlockImportAdapter<Self::BlockImport>, Option<BoxJustificationImport<Block>>, PeerData)
	{
		let (client, backend) = (client.as_client(), client.as_backend());
		let (import, link) =
			block_import(client.clone(), 32, &self.test_config, LongestChain::new(backend), None)
				.expect("Could not create block import for fresh peer.");
		let justification_import = Box::new(import.clone());
		(BlockImportAdapter::new(import), Some(justification_import), Mutex::new(Some(link)))
	}

	fn peer(&mut self, i: usize) -> &mut GrandpaPeer {
		&mut self.peers[i]
	}

	fn peers(&self) -> &Vec<GrandpaPeer> {
		&self.peers
	}

	fn peers_mut(&mut self) -> &mut Vec<GrandpaPeer> {
		&mut self.peers
	}

	fn mut_peers<F: FnOnce(&mut Vec<GrandpaPeer>)>(&mut self, closure: F) {
		closure(&mut self.peers);
	}
}

fn forced_change_log(median: BlockNumber, authorities: AuthorityList) -> DigestItem {
	DigestItem::Consensus(
		GRANDPA_ENGINE_ID,
		ConsensusLog::ForcedChange(
			median,
			ScheduledChange { next_authorities: authorities, delay: 0 },
		)
		.encode(),
	)
}

/// `ConsensusLog::ScheduledChange` with an ed25519 list, as a runtime before the switch emits it.
fn classical_scheduled_change_log() -> DigestItem {
	DigestItem::Consensus(GRANDPA_ENGINE_ID, (1u8, classical_list(3), 0 as BlockNumber).encode())
}

/// A block on `parent` carrying `logs`.
fn block_on(client: &PeersFullClient, parent: Hash, logs: Vec<DigestItem>) -> Block {
	let mut builder = BlockBuilderBuilder::new(client)
		.on_parent_block(parent)
		.fetch_parent_block_number(client)
		.unwrap()
		.build()
		.unwrap();
	for log in logs {
		builder.push_deposit_log_digest_item(log).unwrap();
	}
	builder.build().unwrap().block
}

fn import_params(block: Block) -> BlockImportParams<Block> {
	let mut import = BlockImportParams::new(BlockOrigin::File, block.header);
	import.body = Some(block.extrinsics);
	import.fork_choice = Some(ForkChoiceStrategy::LongestChain);
	import
}

#[test]
fn protocol_has_no_legacy_names() {
	assert_eq!(grandpa_protocol_name::NAME, "/grandpa/2");
	assert!(grandpa_protocol_name::LEGACY_NAMES.is_empty());
}

#[test]
fn genesis_list_falls_back_to_bootstrap_set() {
	let bootstrap = sp_consensus_grandpa::bootstrap_authority().unwrap();
	assert_eq!(
		decode_genesis_authorities(&classical_list(3).encode()).unwrap(),
		vec![(bootstrap, 1)]
	);
	let hybrid = make_ids(&NAMES);
	assert_eq!(decode_genesis_authorities(&hybrid.encode()).unwrap(), hybrid);
}

#[test]
fn aux_v3_ed25519_set_becomes_bootstrap_set() {
	let client = substrate_test_runtime_client::new();
	let classical_set = (
		classical_list(3),
		7u64,
		fork_tree::ForkTree::<H256, u64, ()>::new(),
		Vec::<()>::new(),
		AuthoritySetChanges::<u64>::empty(),
	);
	client
		.insert_aux(
			&[
				(&b"grandpa_schema_version"[..], &3u32.encode()[..]),
				(&b"grandpa_voters"[..], &classical_set.encode()[..]),
				(&b"grandpa_completed_round"[..], &[1u8, 2, 3][..]),
				(&b"grandpa_best_justification"[..], &[4u8, 5, 6][..]),
			],
			&[],
		)
		.unwrap();

	let data = load_persistent::<Block, _, _>(&client, H256::zero(), 0, || unreachable!()).unwrap();

	assert!(data.authority_set.is_bootstrap());
	assert_eq!(data.authority_set.set_id(), 0);
	assert!(matches!(&*data.set_state.read(), VoterSetState::Paused { .. }));
	assert_eq!(client.get_aux(b"grandpa_schema_version").unwrap(), Some(4u32.encode()));
	assert_eq!(client.get_aux(b"grandpa_best_justification").unwrap(), None);

	let again =
		load_persistent::<Block, _, _>(&client, H256::zero(), 0, || unreachable!()).unwrap();
	assert!(again.authority_set.is_bootstrap());
}

#[test]
fn aux_v3_hybrid_set_is_kept() {
	let client = substrate_test_runtime_client::new();
	let set = AuthoritySet::<H256, u64>::genesis(make_ids(&NAMES)).unwrap();
	client
		.insert_aux(
			&[
				(&b"grandpa_schema_version"[..], &3u32.encode()[..]),
				(&b"grandpa_voters"[..], &set.encode()[..]),
			],
			&[],
		)
		.unwrap();

	let data = load_persistent::<Block, _, _>(&client, H256::zero(), 0, || unreachable!()).unwrap();

	assert_eq!(data.authority_set.clone_inner(), set);
	assert!(matches!(&*data.set_state.read(), VoterSetState::Live { .. }));
	assert_eq!(client.get_aux(b"grandpa_schema_version").unwrap(), Some(4u32.encode()));
}

#[test]
fn fresh_node_with_ed25519_genesis_holds_bootstrap_set() {
	let client = substrate_test_runtime_client::new();
	let data = load_persistent::<Block, _, _>(&client, H256::zero(), 0, || {
		decode_genesis_authorities(&classical_list(3).encode())
	})
	.unwrap();
	assert!(data.authority_set.is_bootstrap());
	assert!(matches!(&*data.set_state.read(), VoterSetState::Paused { .. }));
}

#[tokio::test]
async fn bootstrap_set_skips_ed25519_data() {
	let mut net = GrandpaTestNet::new(TestApi::classical(), 1);
	let client = net.peer(0).client().as_client();
	let peer_client = net.peer(0).client().clone();
	let (block_import, justification_import, link) = net.make_block_import(peer_client);
	let link = link.lock().take().unwrap();

	let genesis = client.info().genesis_hash;
	let block = block_on(&client, genesis, vec![classical_scheduled_change_log()]);
	let hash = block.header.hash();
	let mut params = import_params(block);
	params.justifications = Some(Justifications::from((GRANDPA_ENGINE_ID, vec![1, 2, 3])));
	let result = block_import.import_block(params).await.unwrap();

	assert_matches::assert_matches!(result, ImportResult::Imported(aux) if !aux.needs_justification);
	let set = link.persistent_data.authority_set.clone_inner();
	assert!(set.is_bootstrap());
	assert_eq!(set.pending_changes().count(), 0);
	assert_eq!(client.info().finalized_number, 0);

	let result = justification_import
		.unwrap()
		.import_justification(hash, 1, (GRANDPA_ENGINE_ID, vec![1, 2, 3]))
		.await;
	assert!(result.is_err());
}

#[tokio::test]
async fn forced_change_takes_runtime_set_id_and_repeats_are_no_ops() {
	let mut net = GrandpaTestNet::new(TestApi::classical(), 1);
	let hashes = net.peer(0).push_blocks(3, false);
	let client = net.peer(0).client().as_client();
	// A current set with id 4, whose runtime reports set id 0.
	let current = AuthoritySet::<H256, u64>::new(
		make_ids(&NAMES[1..]),
		4,
		fork_tree::ForkTree::new(),
		Vec::new(),
		AuthoritySetChanges::empty(),
	)
	.unwrap();
	client
		.insert_aux(&[(&b"grandpa_voters"[..], &current.encode()[..])], &[])
		.unwrap();
	let peer_client = net.peer(0).client().clone();
	let (block_import, _, link) = net.make_block_import(peer_client);
	let mut link = link.lock().take().unwrap();
	let voters = make_ids(&NAMES);

	let switch = block_on(&client, hashes[2], vec![forced_change_log(3, voters.clone())]);
	block_import.import_block(import_params(switch)).await.unwrap();

	let set = link.persistent_data.authority_set.clone_inner();
	assert_eq!(set.current(), (1, &voters[..]));
	assert_eq!(set.authority_set_changes, vec![(0, 3)].into());
	assert_eq!(load_authorities::<_, H256, u64>(&*client).unwrap(), set);
	let commands = std::iter::from_fn(|| link.voter_commands_rx.try_recv().ok())
		.filter(|c| matches!(c, VoterCommand::ChangeAuthorities(_)))
		.count();
	assert_eq!(commands, 1);

	let sibling = block_on(
		&client,
		hashes[2],
		vec![DigestItem::Other(vec![1]), forced_change_log(3, voters.clone())],
	);
	block_import.import_block(import_params(sibling)).await.unwrap();
	assert_eq!(link.persistent_data.authority_set.clone_inner(), set);
	assert!(link.voter_commands_rx.try_recv().is_err(), "no command for the sibling");

	let other = make_ids(&NAMES[..3]);
	let sibling = block_on(
		&client,
		hashes[2],
		vec![DigestItem::Other(vec![2]), forced_change_log(3, other.clone())],
	);
	block_import.import_block(import_params(sibling)).await.unwrap();
	let set = link.persistent_data.authority_set.clone_inner();
	assert_eq!(set.current(), (1, &other[..]));
}

fn create_keystore(name: &str) -> KeystorePtr {
	let keystore = MemoryKeystore::new();
	keystore
		.ed25519_ml_dsa65_generate_new(GRANDPA_PQ, Some(&format!("//{name}")))
		.expect("Creates authority key");
	keystore.into()
}

fn initialize_grandpa(net: &mut GrandpaTestNet) -> impl Future<Output = ()> {
	let voters = stream::FuturesUnordered::new();
	for (peer_id, name) in NAMES.iter().enumerate() {
		let link = net.peers[peer_id].data.lock().take().expect("link initialized at startup; qed");
		let network = net.peers[peer_id].network_service().clone();
		let sync = net.peers[peer_id].sync_service().clone();
		let notification_service = net.peers[peer_id]
			.take_notification_service(&grandpa_protocol_name::NAME.into())
			.unwrap();
		let grandpa_params = GrandpaParams {
			config: Config {
				gossip_duration: Duration::from_millis(500),
				justification_generation_period: 32,
				keystore: Some(create_keystore(name)),
				name: Some(format!("peer#{peer_id}")),
				local_role: Role::Authority,
				observer_enabled: true,
				telemetry: None,
				protocol_name: grandpa_protocol_name::NAME.into(),
			},
			link,
			network,
			sync,
			notification_service,
			voting_rule: (),
			prometheus_registry: None,
			shared_voter_state: SharedVoterState::empty(),
			offchain_tx_pool_factory: OffchainTransactionPoolFactory::new(
				RejectAllTxPool::default(),
			),
			telemetry: None,
		};
		voters.push(run_grandpa_voter(grandpa_params).expect("all in order"));
	}
	voters.for_each(|_| async move {})
}

#[tokio::test]
async fn hybrid_voters_finalize_after_the_switch() {
	sp_tracing::try_init_simple();
	let mut net = GrandpaTestNet::new(TestApi::classical(), NAMES.len());
	let voters_future = initialize_grandpa(&mut net);
	let net = Arc::new(Mutex::new(net));

	net.lock().peer(0).generate_blocks(1, BlockOrigin::File, |mut builder| {
		builder.push_deposit_log_digest_item(classical_scheduled_change_log()).unwrap();
		builder.build().unwrap().block
	});
	net.lock().peer(0).push_blocks(4, false);
	net.lock().peer(0).generate_blocks(1, BlockOrigin::File, |mut builder| {
		builder
			.push_deposit_log_digest_item(forced_change_log(5, make_ids(&NAMES)))
			.unwrap();
		builder.build().unwrap().block
	});
	net.lock().peer(0).push_blocks(14, false);
	net.lock().run_until_sync().await;

	for peer in net.lock().peers().iter() {
		assert_eq!(peer.client().info().best_number, 20);
		assert_eq!(peer.client().info().finalized_number, 0);
		let set: AuthoritySet<Hash, BlockNumber> =
			load_authorities(&*peer.client().as_client()).unwrap();
		assert_eq!(set.current(), (1, &make_ids(&NAMES)[..]));
	}

	tokio::spawn(voters_future);
	let finalized: Vec<Pin<Box<dyn Future<Output = ()> + Send>>> = (0..NAMES.len())
		.map(|i| {
			let client = net.lock().peers[i].client().clone();
			Box::pin(
				client
					.finality_notification_stream()
					.take_while(|n| future::ready(*n.header.number() < 20))
					.for_each(|_| future::ready(())),
			) as Pin<Box<dyn Future<Output = ()> + Send>>
		})
		.collect();
	let drive = future::poll_fn(|cx| {
		net.lock().poll(cx);
		Poll::<()>::Pending
	});
	future::select(Box::pin(future::join_all(finalized)), drive).await;

	for peer in net.lock().peers().iter() {
		assert_eq!(peer.client().info().finalized_number, 20);
	}
}
