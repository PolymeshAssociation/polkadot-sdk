// Copyright (C) Parity Technologies (UK) Ltd.
// This file is part of Substrate.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// Substrate is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Substrate is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Substrate. If not, see <https://www.gnu.org/licenses/>.

//! Utilities for generating and verifying GRANDPA warp sync proofs.

use codec::{Decode, DecodeAll, Encode};

use crate::{
	aux_schema::latest_pq_justified,
	best_justification,
	communication::pq::{verify_justification, PqVoters},
	find_pq_set_change, find_scheduled_change, AuthoritySetChanges, AuthoritySetHardFork,
	BlockNumberOps, GrandpaJustification, PqSet, SharedAuthoritySet,
};
use sc_client_api::Backend as ClientBackend;
use sc_network_sync::strategy::warp::{
	EncodedProof, VerificationResult, Verifier, WarpSyncProvider,
};
use sp_blockchain::{Backend as BlockchainBackend, HeaderBackend};
use sp_consensus_grandpa::{pq, AuthorityList, SetId, GRANDPA_ENGINE_ID};
use sp_runtime::{
	generic::BlockId,
	traits::{Block as BlockT, Header as HeaderT, NumberFor, One},
	Justifications,
};

use std::{collections::HashMap, sync::Arc};

/// Warp proof processing error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Decoding error.
	#[error("Failed to decode block hash: {0}.")]
	DecodeScale(#[from] codec::Error),
	/// Client backend error.
	#[error("{0}")]
	Client(#[from] sp_blockchain::Error),
	/// Invalid request data.
	#[error("{0}")]
	InvalidRequest(String),
	/// Invalid warp proof.
	#[error("{0}")]
	InvalidProof(String),
	/// Missing header or authority set change data.
	#[error("Missing required data to be able to answer request.")]
	MissingData,
}

/// The maximum size in bytes of the `WarpSyncProof`.
pub(super) const MAX_WARP_SYNC_PROOF_SIZE: usize = 8 * 1024 * 1024;

/// A proof of an authority set change.
#[derive(Decode, Encode, Debug)]
pub struct WarpSyncFragment<Block: BlockT> {
	/// The last block that the given authority set finalized. This block should contain a digest
	/// signaling an authority set change from which we can fetch the next authority set.
	pub header: Block::Header,
	/// A justification for the header above which proves its finality. In order to validate it the
	/// verifier must be aware of the authorities and set id for which the justification refers to.
	pub justification: GrandpaJustification<Block>,
}

/// An accumulated proof of multiple authority set changes. When any fragment has a post-quantum
/// justification, the encoded proof is followed by the encoded `pq_justifications`.
#[derive(Decode, Encode)]
pub struct WarpSyncProof<Block: BlockT> {
	proofs: Vec<WarpSyncFragment<Block>>,
	is_finished: bool,
	/// The post-quantum justification of each fragment, in order.
	// Appended after the upstream encoding, and only when a fragment has one, so a proof
	// without PQ justifications decodes on nodes without PQ support.
	#[codec(skip)]
	pq_justifications: Vec<Option<pq::PqJustification>>,
}

impl<Block: BlockT> WarpSyncProof<Block> {
	/// Generates a warp sync proof starting at the given block. It will generate authority set
	/// change proofs for all changes that happened from `begin` until the current authority set
	/// (capped by MAX_WARP_SYNC_PROOF_SIZE). A forced change whose last block of the old set is in
	/// `hard_forks` is crossed without a fragment.
	fn generate<Backend>(
		backend: &Backend,
		begin: Block::Hash,
		set_changes: &AuthoritySetChanges<NumberFor<Block>>,
		hard_forks: &HashMap<(Block::Hash, NumberFor<Block>), (SetId, AuthorityList)>,
		pq_required: bool,
	) -> Result<WarpSyncProof<Block>, Error>
	where
		Backend: ClientBackend<Block>,
	{
		// TODO: cache best response (i.e. the one with lowest begin_number)
		let blockchain = backend.blockchain();

		let begin_number = blockchain
			.block_number_from_id(&BlockId::Hash(begin))?
			.ok_or_else(|| Error::InvalidRequest("Missing start block".to_string()))?;

		if begin_number > blockchain.info().finalized_number {
			return Err(Error::InvalidRequest("Start block is not finalized".to_string()));
		}

		let canon_hash = blockchain.hash(begin_number)?.expect(
			"begin number is lower than finalized number; \
			 all blocks below finalized number must have been imported; \
			 qed.",
		);

		if canon_hash != begin {
			return Err(Error::InvalidRequest(
				"Start block is not in the finalized chain".to_string(),
			));
		}

		let mut proofs = Vec::new();
		let mut pq_justifications = Vec::new();
		let mut proofs_encoded_len = 0;
		let mut proof_limit_reached = false;

		let set_changes = set_changes.iter_from(begin_number).ok_or(Error::MissingData)?;

		for (_, last_block) in set_changes {
			let hash = blockchain.block_hash_from_id(&BlockId::Number(*last_block))?
				.expect("header number comes from previously applied set changes; corresponding hash must exist in db; qed.");

			let header = blockchain
				.header(hash)?
				.expect("header hash obtained from header number exists in db; corresponding header must exist in db too; qed.");

			// the last block in a set is the one that triggers a change to the next set,
			// therefore the block must have a digest that signals the authority set change
			if find_scheduled_change::<Block>(&header).is_none() {
				// A listed forced change is crossed by the verifier from its own list.
				if hard_forks.contains_key(&(hash, *last_block)) {
					continue;
				}
				// if it doesn't contain a signal for standard change then the set must have changed
				// through a forced changed, in which case we stop collecting proofs as the chain of
				// trust in authority handoffs was broken.
				break;
			}

			let justifications = blockchain.justifications(header.hash())?;
			let pq_justification = justifications
				.as_ref()
				.and_then(|just| just.get(pq::ENGINE_ID))
				.and_then(|just| pq::PqJustification::decode_all(&mut &just[..]).ok());
			let justification = justifications
				.and_then(|just| just.into_justification(GRANDPA_ENGINE_ID))
				.ok_or_else(|| Error::MissingData)?;

			let justification = GrandpaJustification::<Block>::decode_all(&mut &justification[..])?;

			let proof = WarpSyncFragment { header: header.clone(), justification };
			let proof_size = proof.encoded_size() + pq_justification.encoded_size();

			// Check for the limit. We remove some bytes from the maximum size, because we're only
			// counting the size of the `WarpSyncFragment`s. The extra margin is here to leave
			// room for rest of the data (the size of the `Vec` and the boolean).
			if proofs_encoded_len + proof_size >= MAX_WARP_SYNC_PROOF_SIZE - 50 {
				proof_limit_reached = true;
				break;
			}

			proofs_encoded_len += proof_size;
			proofs.push(proof);
			pq_justifications.push(pq_justification);
		}

		let is_finished = if proof_limit_reached {
			false
		} else {
			// The latest block must be higher than the last authority set change. If we didn't
			// prove any authority set change then it must be higher or equal to the initial warp
			// sync block.
			let limit = proofs
				.last()
				.map(|proof| proof.justification.target().0 + One::one())
				.unwrap_or(begin_number);

			// A latest set in phase `Required` ends the proof at its latest block stored with a
			// post-quantum justification, which the best justification in aux storage has not.
			let latest = if pq_required {
				Self::latest_pq_fragment(backend, limit)?
			} else {
				best_justification(backend)?
					.filter(|justification| justification.target().0 >= limit)
					.map(|justification| {
						let header = blockchain.header(justification.target().1)?.expect(
							"header hash corresponds to a justification in db; must exist in db \
							 as well; qed.",
						);
						Ok::<_, Error>((WarpSyncFragment { header, justification }, None))
					})
					.transpose()?
			};

			if let Some((proof, pq_justification)) = latest {
				let proof_size = proof.encoded_size() + pq_justification.encoded_size();

				// Check for the limit. We remove some bytes from the maximum size, because we're
				// only counting the size of the `WarpSyncFragment`s. The extra margin is here
				// to leave room for rest of the data (the size of the `Vec` and the boolean).
				if proofs_encoded_len + proof_size >= MAX_WARP_SYNC_PROOF_SIZE - 50 {
					false
				} else {
					proofs.push(proof);
					pq_justifications.push(pq_justification);
					true
				}
			} else {
				true
			}
		};

		let final_outcome = WarpSyncProof { proofs, is_finished, pq_justifications };
		debug_assert!(final_outcome.encode_with_pq().len() <= MAX_WARP_SYNC_PROOF_SIZE);
		Ok(final_outcome)
	}

	/// The fragment of the latest finalized block stored with a post-quantum justification, if it
	/// is at or above `limit`, with that justification.
	fn latest_pq_fragment<Backend>(
		backend: &Backend,
		limit: NumberFor<Block>,
	) -> Result<Option<(WarpSyncFragment<Block>, Option<pq::PqJustification>)>, Error>
	where
		Backend: ClientBackend<Block>,
	{
		let blockchain = backend.blockchain();
		let Some((number, hash)) = latest_pq_justified::<_, Block>(backend)? else {
			return Ok(None);
		};
		if number < limit || blockchain.hash(number)? != Some(hash) {
			return Ok(None);
		}
		let Some(justifications) = blockchain.justifications(hash)? else { return Ok(None) };
		let pq_justification = justifications
			.get(pq::ENGINE_ID)
			.and_then(|just| pq::PqJustification::decode_all(&mut &just[..]).ok());
		let (Some(pq_justification), Some(justification)) =
			(pq_justification, justifications.into_justification(GRANDPA_ENGINE_ID))
		else {
			return Ok(None);
		};
		let justification = GrandpaJustification::<Block>::decode_all(&mut &justification[..])?;
		let header = blockchain
			.header(hash)?
			.expect("hash of a finalized block number; its header must exist in db; qed.");
		Ok(Some((WarpSyncFragment { header, justification }, Some(pq_justification))))
	}

	/// The encoded proof, followed by the post-quantum justifications if any fragment has one.
	fn encode_with_pq(&self) -> Vec<u8> {
		let mut encoded = self.encode();
		if self.pq_justifications.iter().any(Option::is_some) {
			self.pq_justifications.encode_to(&mut encoded);
		}
		encoded
	}

	/// Decodes what [`Self::encode_with_pq`] encodes.
	fn decode_with_pq(mut encoded: &[u8]) -> Result<Self, codec::Error> {
		let mut proof = Self::decode(&mut encoded)?;
		proof.pq_justifications = if encoded.is_empty() {
			vec![None; proof.proofs.len()]
		} else {
			Vec::<Option<pq::PqJustification>>::decode_all(&mut encoded)?
		};
		if proof.pq_justifications.len() != proof.proofs.len() {
			return Err("Post-quantum justifications do not match the fragments".into());
		}
		Ok(proof)
	}

	/// Verifies the warp sync proof starting at the given set id, authorities and post-quantum
	/// set. Verification stops when either the proof is exhausted or finality for the target
	/// header can be proven. If the proof is valid the new set id, authorities and post-quantum
	/// set are returned. A fragment of a set in phase `Required` needs its post-quantum
	/// justification. Before each fragment the latest hard fork below it with a higher set id
	/// replaces the set, with no post-quantum set.
	fn verify(
		&self,
		set_id: SetId,
		authorities: AuthorityList,
		pq: Option<PqSet>,
		hard_forks: &HashMap<(Block::Hash, NumberFor<Block>), (SetId, AuthorityList)>,
	) -> Result<(SetId, AuthorityList, Option<PqSet>), Error>
	where
		NumberFor<Block>: BlockNumberOps,
	{
		let mut current_set_id = set_id;
		let mut current_authorities = authorities;
		let mut current_pq = pq;

		for (fragment_num, proof) in self.proofs.iter().enumerate() {
			let hash = proof.header.hash();
			let number = *proof.header.number();

			if let Some((set_id, list)) = hard_forks
				.iter()
				.filter(|((_, fork_number), (fork_set_id, _))| {
					*fork_number < number && *fork_set_id > current_set_id
				})
				.max_by_key(|(_, (fork_set_id, _))| *fork_set_id)
				.map(|(_, fork)| fork)
			{
				current_set_id = *set_id;
				current_authorities = list.clone();
				// A hard fork lists classical authorities only, so its PQ set is unknown.
				current_pq = None;
			}

			if let Some((set_id, list)) = hard_forks.get(&(hash, number)) {
				current_set_id = *set_id;
				current_authorities = list.clone();
				// A hard fork lists classical authorities only, so its PQ set is unknown.
				current_pq = None;
			} else {
				proof
					.justification
					.verify(current_set_id, &current_authorities)
					.map_err(|err| Error::InvalidProof(err.to_string()))?;

				if proof.justification.target().1 != hash {
					return Err(Error::InvalidProof(
						"Mismatch between header and justification".to_owned(),
					));
				}

				let voters =
					PqVoters::new(current_set_id, &current_authorities, current_pq.as_ref());
				if let Some(voters) = voters.filter(|voters| voters.required()) {
					let valid = self
						.pq_justifications
						.get(fragment_num)
						.and_then(Option::as_ref)
						.map_or(false, |pq_justification| {
							verify_justification(&voters, &proof.justification, pq_justification)
						});
					if !valid {
						return Err(Error::InvalidProof(
							"Missing or invalid post-quantum justification".to_string(),
						));
					}
				}

				if let Some(scheduled_change) = find_scheduled_change::<Block>(&proof.header) {
					current_pq =
						find_pq_set_change::<Block>(&proof.header).and_then(PqSet::from_change);
					// `AuthoritySet` enforces this on import. A warp proof is checked without
					// one.
					if current_pq.as_ref().map_or(false, |pq| {
						pq.authorities.len() != scheduled_change.next_authorities.len()
					}) {
						return Err(Error::InvalidProof(
							"Post-quantum keys do not match the authorities".to_string(),
						));
					}
					current_authorities = scheduled_change.next_authorities;
					current_set_id += 1;
				} else if fragment_num != self.proofs.len() - 1 || !self.is_finished {
					// Only the last fragment of the last proof message is allowed to be missing the
					// authority set change.
					return Err(Error::InvalidProof(
						"Header is missing authority set change digest".to_string(),
					));
				}
			}
		}
		Ok((current_set_id, current_authorities, current_pq))
	}
}

/// Implements network API for warp sync.
pub struct NetworkProvider<Block: BlockT, Backend: ClientBackend<Block>>
where
	NumberFor<Block>: BlockNumberOps,
{
	backend: Arc<Backend>,
	authority_set: SharedAuthoritySet<Block::Hash, NumberFor<Block>>,
	hard_forks: HashMap<(Block::Hash, NumberFor<Block>), (SetId, AuthorityList)>,
}

impl<Block: BlockT, Backend: ClientBackend<Block>> NetworkProvider<Block, Backend>
where
	NumberFor<Block>: BlockNumberOps,
{
	/// Create a new instance for a given backend and authority set.
	pub fn new(
		backend: Arc<Backend>,
		authority_set: SharedAuthoritySet<Block::Hash, NumberFor<Block>>,
		hard_forks: Vec<AuthoritySetHardFork<Block>>,
	) -> Self {
		NetworkProvider {
			backend,
			authority_set,
			hard_forks: hard_forks
				.into_iter()
				.map(|fork| (fork.block, (fork.set_id, fork.authorities)))
				.collect(),
		}
	}
}

/// Verifier state for GRANDPA warp sync.
struct VerifierState<Block: BlockT> {
	set_id: SetId,
	authorities: AuthorityList,
	pq: Option<PqSet>,
	next_proof_context: Block::Hash,
}

/// Verifier implementation for GRANDPA warp sync.
struct GrandpaVerifier<Block: BlockT> {
	state: VerifierState<Block>,
	hard_forks: HashMap<(Block::Hash, NumberFor<Block>), (SetId, AuthorityList)>,
	eras_synced: u64,
}

impl<Block: BlockT> Verifier<Block> for GrandpaVerifier<Block>
where
	NumberFor<Block>: BlockNumberOps,
{
	fn verify(
		&mut self,
		proof: &EncodedProof,
	) -> Result<VerificationResult<Block>, Box<dyn std::error::Error + Send + Sync>> {
		let EncodedProof(proof) = proof;
		let proof = WarpSyncProof::<Block>::decode_with_pq(proof.as_slice())
			.map_err(|e| format!("Proof decoding error: {:?}", e))?;
		let last_header = proof
			.proofs
			.last()
			.map(|p| p.header.clone())
			.ok_or_else(|| "Empty proof".to_string())?;

		let (current_set_id, current_authorities, current_pq) =
			(self.state.set_id, self.state.authorities.clone(), self.state.pq.clone());

		let (next_set_id, next_authorities, next_pq) = proof
			.verify(current_set_id, current_authorities, current_pq, &self.hard_forks)
			.map_err(Box::new)?;

		self.state = VerifierState {
			set_id: next_set_id,
			authorities: next_authorities,
			pq: next_pq,
			next_proof_context: last_header.hash(),
		};

		// Track eras synced
		self.eras_synced += proof.proofs.len() as u64;

		let justifications = proof
			.proofs
			.into_iter()
			.zip(proof.pq_justifications)
			.map(|(p, pq_justification)| {
				let mut justifications =
					Justifications::new(vec![(GRANDPA_ENGINE_ID, p.justification.encode())]);
				if let Some(pq_justification) = pq_justification {
					justifications.append((pq::ENGINE_ID, pq_justification.encode()));
				}
				(p.header, justifications)
			})
			.collect::<Vec<_>>();

		if proof.is_finished {
			Ok(VerificationResult::Complete(last_header, justifications))
		} else {
			Ok(VerificationResult::Partial(justifications))
		}
	}

	fn next_proof_context(&self) -> Block::Hash {
		self.state.next_proof_context
	}

	fn status(&self) -> Option<String> {
		Some(format!("{} eras synced", self.eras_synced))
	}
}

impl<Block: BlockT, Backend: ClientBackend<Block>> WarpSyncProvider<Block>
	for NetworkProvider<Block, Backend>
where
	NumberFor<Block>: BlockNumberOps,
{
	fn generate(
		&self,
		start: Block::Hash,
	) -> Result<EncodedProof, Box<dyn std::error::Error + Send + Sync>> {
		let proof = WarpSyncProof::<Block>::generate(
			&*self.backend,
			start,
			&self.authority_set.authority_set_changes(),
			&self.hard_forks,
			self.authority_set
				.inner()
				.pq
				.as_ref()
				.is_some_and(|pq| pq.phase == pq::PqPhase::Required),
		)
		.map_err(Box::new)?;
		Ok(EncodedProof(proof.encode_with_pq()))
	}

	fn create_verifier(&self) -> Box<dyn Verifier<Block>> {
		let authority_set = self.authority_set.inner();
		let genesis_hash = self.backend.blockchain().info().genesis_hash;
		Box::new(GrandpaVerifier {
			state: VerifierState {
				set_id: authority_set.set_id,
				authorities: authority_set.current_authorities.clone(),
				pq: authority_set.pq.clone(),
				next_proof_context: genesis_hash,
			},
			hard_forks: self.hard_forks.clone(),
			eras_synced: 0,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::WarpSyncProof;
	use crate::{AuthoritySetChanges, GrandpaJustification};
	use codec::Encode;
	use rand::prelude::*;
	use sc_block_builder::BlockBuilderBuilder;
	use sp_blockchain::HeaderBackend;
	use sp_consensus::BlockOrigin;
	use sp_consensus_grandpa::GRANDPA_ENGINE_ID;
	use sp_keyring::Ed25519Keyring;
	use std::sync::Arc;
	use substrate_test_runtime_client::{
		BlockBuilderExt, ClientBlockImportExt, ClientExt, DefaultTestClientBuilderExt,
		TestClientBuilder, TestClientBuilderExt,
	};

	#[test]
	fn warp_sync_proof_generate_verify() {
		let mut rng = rand::rngs::StdRng::from_seed([0; 32]);
		let builder = TestClientBuilder::new();
		let backend = builder.backend();
		let client = Arc::new(builder.build());

		let available_authorities = Ed25519Keyring::iter().collect::<Vec<_>>();
		let genesis_authorities = vec![(Ed25519Keyring::Alice.public().into(), 1)];

		let mut current_authorities = vec![Ed25519Keyring::Alice];
		let mut current_set_id = 0;
		let mut authority_set_changes = Vec::new();

		for n in 1..=100 {
			let mut builder = BlockBuilderBuilder::new(&*client)
				.on_parent_block(client.chain_info().best_hash)
				.with_parent_block_number(client.chain_info().best_number)
				.build()
				.unwrap();
			let mut new_authorities = None;

			// we will trigger an authority set change every 10 blocks
			if n != 0 && n % 10 == 0 {
				// pick next authorities and add digest for the set change
				let n_authorities = rng.gen_range(1..available_authorities.len());
				let next_authorities = available_authorities
					.choose_multiple(&mut rng, n_authorities)
					.cloned()
					.collect::<Vec<_>>();

				new_authorities = Some(next_authorities.clone());

				let next_authorities = next_authorities
					.iter()
					.map(|keyring| (keyring.public().into(), 1))
					.collect::<Vec<_>>();

				let digest = sp_runtime::generic::DigestItem::Consensus(
					sp_consensus_grandpa::GRANDPA_ENGINE_ID,
					sp_consensus_grandpa::ConsensusLog::ScheduledChange(
						sp_consensus_grandpa::ScheduledChange { delay: 0u64, next_authorities },
					)
					.encode(),
				);

				builder.push_deposit_log_digest_item(digest).unwrap();
			}

			let block = builder.build().unwrap().block;

			futures::executor::block_on(client.import(BlockOrigin::Own, block)).unwrap();

			if let Some(new_authorities) = new_authorities {
				// generate a justification for this block, finalize it and note the authority set
				// change
				let (target_hash, target_number) = {
					let info = client.info();
					(info.best_hash, info.best_number)
				};

				let mut precommits = Vec::new();
				for keyring in &current_authorities {
					let precommit = finality_grandpa::Precommit { target_hash, target_number };

					let msg = finality_grandpa::Message::Precommit(precommit.clone());
					let encoded = sp_consensus_grandpa::localized_payload(42, current_set_id, &msg);
					let signature = keyring.sign(&encoded[..]).into();

					let precommit = finality_grandpa::SignedPrecommit {
						precommit,
						signature,
						id: keyring.public().into(),
					};

					precommits.push(precommit);
				}

				let commit = finality_grandpa::Commit { target_hash, target_number, precommits };

				let justification = GrandpaJustification::from_commit(&client, 42, commit).unwrap();

				client
					.finalize_block(target_hash, Some((GRANDPA_ENGINE_ID, justification.encode())))
					.unwrap();

				authority_set_changes.push((current_set_id, n));

				current_set_id += 1;
				current_authorities = new_authorities;
			}
		}

		let authority_set_changes = AuthoritySetChanges::from(authority_set_changes);

		// generate a warp sync proof
		let genesis_hash = client.hash(0).unwrap().unwrap();

		let warp_sync_proof = WarpSyncProof::generate(
			&*backend,
			genesis_hash,
			&authority_set_changes,
			&Default::default(),
			false,
		)
		.unwrap();

		// verifying the proof should yield the last set id and authorities
		let (new_set_id, new_authorities, _) = warp_sync_proof
			.verify(0, genesis_authorities, None, &Default::default())
			.unwrap();

		let expected_authorities = current_authorities
			.iter()
			.map(|keyring| (keyring.public().into(), 1))
			.collect::<Vec<_>>();

		assert_eq!(new_set_id, current_set_id);
		assert_eq!(new_authorities, expected_authorities);
		// Without post-quantum justifications the encoding is the upstream one.
		assert_eq!(warp_sync_proof.encode_with_pq(), warp_sync_proof.encode());
	}

	#[test]
	fn warp_sync_proof_carries_pq_justifications_of_required_sets() {
		use crate::PqSet;
		use sp_consensus_grandpa::pq::{self, PqJustification, PqPhase, PqSetChange};
		use sp_core::Pair;

		let builder = TestClientBuilder::new();
		let backend = builder.backend();
		let client = Arc::new(builder.build());
		let pq_pair =
			|key: Ed25519Keyring| pq::AuthorityPair::from_string(&key.to_seed(), None).unwrap();
		let ids = |keys: &[Ed25519Keyring]| {
			keys.iter().map(|key| (key.public().into(), 1)).collect::<Vec<_>>()
		};

		// Set 1, Alice and Bob, signalled at #10 and in phase `Required`; set 2, Bob, at #20, which
		// finalizes #25.
		let changes = [
			(10, vec![Ed25519Keyring::Alice], vec![Ed25519Keyring::Alice, Ed25519Keyring::Bob]),
			(20, vec![Ed25519Keyring::Alice, Ed25519Keyring::Bob], vec![Ed25519Keyring::Bob]),
		];
		for n in 1..=25u64 {
			let mut builder = BlockBuilderBuilder::new(&*client)
				.on_parent_block(client.chain_info().best_hash)
				.with_parent_block_number(client.chain_info().best_number)
				.build()
				.unwrap();
			let change = changes.iter().position(|(at, _, _)| *at == n);
			if let Some(set_id) = change {
				let next = &changes[set_id].2;
				let digest = sp_runtime::generic::DigestItem::Consensus(
					GRANDPA_ENGINE_ID,
					sp_consensus_grandpa::ConsensusLog::ScheduledChange(
						sp_consensus_grandpa::ScheduledChange {
							delay: 0u64,
							next_authorities: ids(next),
						},
					)
					.encode(),
				);
				builder.push_deposit_log_digest_item(digest).unwrap();
				let pq_change = PqSetChange {
					set_id: set_id as u64 + 1,
					authorities: next.iter().map(|key| pq_pair(*key).public()).collect(),
					phase: PqPhase::Required,
				};
				let digest =
					sp_runtime::generic::DigestItem::Consensus(pq::ENGINE_ID, pq_change.encode());
				builder.push_deposit_log_digest_item(digest).unwrap();
			}
			let block = builder.build().unwrap().block;
			futures::executor::block_on(client.import(BlockOrigin::Own, block)).unwrap();

			let Some(set_id) = change.or((n == 25).then_some(2)) else { continue };
			let (target_hash, target_number) = (client.info().best_hash, client.info().best_number);
			let precommit = finality_grandpa::Precommit { target_hash, target_number };
			let message = finality_grandpa::Message::Precommit(precommit.clone());
			let set_id = set_id as u64;
			let voters = changes.get(set_id as usize).map_or(&changes[1].2, |change| &change.1);
			let precommits = voters
				.iter()
				.map(|key| finality_grandpa::SignedPrecommit {
					precommit: precommit.clone(),
					signature: key
						.sign(&sp_consensus_grandpa::localized_payload(42, set_id, &message))
						.into(),
					id: key.public().into(),
				})
				.collect();
			let commit = finality_grandpa::Commit { target_hash, target_number, precommits };
			let justification = GrandpaJustification::from_commit(&client, 42, commit).unwrap();
			client
				.finalize_block(target_hash, Some((GRANDPA_ENGINE_ID, justification.encode())))
				.unwrap();
			// Set 0 has no post-quantum keys.
			if set_id >= 1 {
				let signatures = voters
					.iter()
					.map(|key| pq_pair(*key).sign(&pq::signing_payload(42, set_id, &message)))
					.collect();
				let pq_justification = PqJustification { signatures };
				sc_client_api::Backend::append_justification(
					&*backend,
					target_hash,
					(pq::ENGINE_ID, pq_justification.encode()),
				)
				.unwrap();
				crate::aux_schema::update_latest_pq_justified::<
					substrate_test_runtime_client::runtime::Block,
					_,
					_,
				>(target_number, target_hash, |insert| {
					sc_client_api::AuxStore::insert_aux(&*client, insert, &[])
				})
				.unwrap();
			}
		}

		let changes = AuthoritySetChanges::from(vec![(0, 10), (1, 20)]);
		let genesis_hash = client.hash(0).unwrap().unwrap();

		// A latest set in phase `Required` ends the proof at #25, its latest block stored with a
		// post-quantum justification.
		let proof =
			WarpSyncProof::generate(&*backend, genesis_hash, &changes, &Default::default(), true)
				.unwrap();
		assert_eq!(proof.proofs.len(), 3);
		assert_eq!(proof.proofs[2].header.number, 25);
		assert!(proof.pq_justifications[2].is_some());
		assert!(proof.is_finished);
		let (set_id, ..) = proof
			.verify(0, ids(&[Ed25519Keyring::Alice]), None, &Default::default())
			.unwrap();
		assert_eq!(set_id, 2);

		// Otherwise it ends at the best justification, which this test does not store.
		let proof =
			WarpSyncProof::generate(&*backend, genesis_hash, &changes, &Default::default(), false)
				.unwrap();
		assert_eq!(proof.proofs.len(), 2);
		let proof = WarpSyncProof::<substrate_test_runtime_client::runtime::Block>::decode_with_pq(
			&proof.encode_with_pq(),
		)
		.unwrap();
		assert!(proof.pq_justifications[0].is_none());
		assert!(proof.pq_justifications[1].is_some());

		let (set_id, authorities, pq) = proof
			.verify(0, ids(&[Ed25519Keyring::Alice]), None, &Default::default())
			.unwrap();
		assert_eq!(set_id, 2);
		assert_eq!(authorities, ids(&[Ed25519Keyring::Bob]));
		assert_eq!(
			pq,
			Some(PqSet {
				authorities: vec![pq_pair(Ed25519Keyring::Bob).public()],
				phase: PqPhase::Required,
			})
		);

		// Set 1 is in phase `Required`, so its fragment needs the post-quantum justification.
		let mut stripped = proof;
		stripped.pq_justifications = vec![None, None];
		assert!(stripped
			.verify(0, ids(&[Ed25519Keyring::Alice]), None, &Default::default())
			.is_err());
	}

	#[test]
	fn warp_sync_proof_crosses_listed_forced_change() {
		use std::collections::HashMap;

		let builder = TestClientBuilder::new();
		let backend = builder.backend();
		let client = Arc::new(builder.build());
		let ids = |keys: &[Ed25519Keyring]| {
			keys.iter().map(|key| (key.public().into(), 1)).collect::<Vec<_>>()
		};

		// Set 0, Alice, signals set 1 at #10. Set 1 ends at #15 by a forced change to set 2,
		// Charlie. Set 2 signals set 3, Dave, at #20, and set 3 signals set 4, Eve, at #30.
		let changes = [
			(10, 0, Ed25519Keyring::Alice, vec![Ed25519Keyring::Alice, Ed25519Keyring::Bob]),
			(20, 2, Ed25519Keyring::Charlie, vec![Ed25519Keyring::Dave]),
			(30, 3, Ed25519Keyring::Dave, vec![Ed25519Keyring::Eve]),
		];
		for n in 1..=30u64 {
			let mut builder = BlockBuilderBuilder::new(&*client)
				.on_parent_block(client.chain_info().best_hash)
				.with_parent_block_number(client.chain_info().best_number)
				.build()
				.unwrap();
			let change = changes.iter().find(|(at, ..)| *at == n);
			if let Some((_, _, _, next)) = change {
				let digest = sp_runtime::generic::DigestItem::Consensus(
					GRANDPA_ENGINE_ID,
					sp_consensus_grandpa::ConsensusLog::ScheduledChange(
						sp_consensus_grandpa::ScheduledChange {
							delay: 0u64,
							next_authorities: ids(next),
						},
					)
					.encode(),
				);
				builder.push_deposit_log_digest_item(digest).unwrap();
			}
			let block = builder.build().unwrap().block;
			futures::executor::block_on(client.import(BlockOrigin::Own, block)).unwrap();

			let Some((_, set_id, voter, _)) = change else { continue };
			let (target_hash, target_number) = (client.info().best_hash, client.info().best_number);
			let precommit = finality_grandpa::Precommit { target_hash, target_number };
			let message = finality_grandpa::Message::Precommit(precommit.clone());
			let precommits = vec![finality_grandpa::SignedPrecommit {
				precommit,
				signature: voter
					.sign(&sp_consensus_grandpa::localized_payload(42, *set_id, &message))
					.into(),
				id: voter.public().into(),
			}];
			let commit = finality_grandpa::Commit { target_hash, target_number, precommits };
			let justification = GrandpaJustification::from_commit(&client, 42, commit).unwrap();
			client
				.finalize_block(target_hash, Some((GRANDPA_ENGINE_ID, justification.encode())))
				.unwrap();
		}

		let changes = AuthoritySetChanges::from(vec![(0, 10), (1, 15), (2, 20), (3, 30)]);
		let genesis_hash = client.hash(0).unwrap().unwrap();
		let genesis_authorities = ids(&[Ed25519Keyring::Alice]);

		// Unlisted, the proof stops at set 1.
		let proof =
			WarpSyncProof::generate(&*backend, genesis_hash, &changes, &Default::default(), false)
				.unwrap();
		assert_eq!(proof.proofs.len(), 1);
		let (set_id, _, _) =
			proof.verify(0, genesis_authorities.clone(), None, &Default::default()).unwrap();
		assert_eq!(set_id, 1);

		let hard_forks: HashMap<_, _> =
			[((client.hash(15).unwrap().unwrap(), 15), (2, ids(&[Ed25519Keyring::Charlie])))]
				.into_iter()
				.collect();
		let proof =
			WarpSyncProof::generate(&*backend, genesis_hash, &changes, &hard_forks, false).unwrap();
		assert_eq!(proof.proofs.len(), 3);
		let (set_id, authorities, _) =
			proof.verify(0, genesis_authorities.clone(), None, &hard_forks).unwrap();
		assert_eq!(set_id, 4);
		assert_eq!(authorities, ids(&[Ed25519Keyring::Eve]));

		// A verifier without the hard fork checks set 2's justification against set 1.
		assert!(proof.verify(0, genesis_authorities, None, &Default::default()).is_err());
	}
}
