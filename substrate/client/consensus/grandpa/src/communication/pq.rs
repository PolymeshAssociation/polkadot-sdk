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

//! `/grandpa-pq/1`: the post-quantum signatures of GRANDPA votes, commits and catch-ups, gossiped
//! beside `/grandpa/1` under its round and global topics and its peer views. For a set in phase
//! `Shadow` or above a voter signs each vote with its `grpq` key, and a node checks the signatures
//! of the others and pairs each classical vote with the post-quantum vote of the same voter, stage
//! and message. Under `Shadow` the classical messages decide and the pairing is counted. Under
//! `Required` a classical vote reaches the voter only once paired, and commits and catch-ups reach
//! it only from `/grandpa-pq/1`, where each carries the classical message and the post-quantum
//! signature of each of its votes.

use std::{
	collections::{BTreeMap, HashMap},
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
	time::{Duration, Instant},
};

use codec::{Decode, DecodeAll, Encode};
use finality_grandpa::voter_set::VoterSet;
use futures::prelude::*;
use log::{debug, info, warn};
use parking_lot::{Mutex, RwLock};
use prometheus_endpoint::{
	exponential_buckets, register, CounterVec, Histogram, HistogramOpts, Opts, PrometheusError,
	Registry, U64,
};
use sc_network::{types::ProtocolName, NotificationService, ReputationChange};
use sc_network_gossip::{
	GossipEngine, MessageIntent, ValidationResult, Validator, ValidatorContext,
};
use sc_network_types::PeerId;
use sc_utils::mpsc::{tracing_unbounded, TracingUnboundedReceiver, TracingUnboundedSender};
use sp_application_crypto::AppCrypto;
use sp_consensus_grandpa::{
	pq::{self, PqPhase},
	AuthorityId, AuthorityWeight, RoundNumber, SetId as SetIdNumber,
};
use sp_keystore::KeystorePtr;
use sp_runtime::traits::{Block as BlockT, NumberFor};

use super::{
	benefit, check_catch_up, check_compact_commit, cost, global_topic,
	gossip::{CatchUpReply, Consider, GossipValidator, Misbehavior, PeerReport, REBROADCAST_AFTER},
	round_topic, Network, Round, SetId, Syncing,
};
use crate::{
	authorities::PqSet, justification::GrandpaJustification, CatchUp, Commit, CompactCommit,
	Message, SignedMessage, LOG_TARGET,
};

pub mod grandpa_pq_protocol_name {
	use sc_chain_spec::ChainSpec;
	use sc_network::types::ProtocolName;

	pub(crate) const NAME: &str = "/grandpa-pq/1";

	/// Name of the post-quantum GRANDPA notifications protocol.
	pub fn standard_name<Hash: AsRef<[u8]>>(
		genesis_hash: &Hash,
		chain_spec: &Box<dyn ChainSpec>,
	) -> ProtocolName {
		super::super::grandpa_protocol_name::with_chain_prefix(genesis_hash, chain_spec, NAME)
	}
}

/// Size limit of a `/grandpa-pq/1` notification. Fits a catch-up of 256 voters that each
/// equivocated in both stages, with its 1,024 ML-DSA-65 signatures.
pub(crate) const MAX_NOTIFICATION_SIZE: u64 = 4 * 1024 * 1024;

/// Rounds before the current one whose votes stay in the pairing.
const PAIRING_ROUNDS: RoundNumber = 3;

/// The authorities of a set in phase `Shadow` or above, with their post-quantum keys in the order
/// of the set's authority list.
#[derive(Debug)]
pub(crate) struct PqVoters {
	pub(crate) set_id: SetIdNumber,
	pub(crate) phase: PqPhase,
	keys: Vec<pq::AuthorityId>,
	indices: HashMap<AuthorityId, u32>,
}

impl PqVoters {
	/// `None` for a set without post-quantum keys, in phase `Off`, or with another number of keys
	/// than authorities.
	pub(crate) fn new(
		set_id: SetIdNumber,
		authorities: &[(AuthorityId, AuthorityWeight)],
		pq: Option<&PqSet>,
	) -> Option<Arc<Self>> {
		let pq = pq.filter(|pq| {
			pq.phase >= PqPhase::Shadow && pq.authorities.len() == authorities.len()
		})?;
		let mut indices = HashMap::with_capacity(authorities.len());
		for (index, (id, _)) in authorities.iter().enumerate() {
			indices.entry(id.clone()).or_insert(index as u32);
		}
		Some(Arc::new(PqVoters { set_id, phase: pq.phase, keys: pq.authorities.clone(), indices }))
	}

	/// Whether a vote counts only with its post-quantum signature.
	pub(crate) fn required(&self) -> bool {
		self.phase >= PqPhase::Required
	}

	/// The index of `id` in the authority list.
	pub(crate) fn index_of(&self, id: &AuthorityId) -> Option<u32> {
		self.indices.get(id).copied()
	}

	/// The post-quantum key of authority `index`.
	pub(crate) fn key(&self, index: u32) -> Option<&pq::AuthorityId> {
		self.keys.get(index as usize)
	}

	/// Whether `signature` is the post-quantum signature of `message` by `id` in round `round`.
	fn verify<H: Encode, N: Encode>(
		&self,
		round: RoundNumber,
		id: &AuthorityId,
		message: &finality_grandpa::Message<H, N>,
		signature: &pq::AuthoritySignature,
	) -> bool {
		use sp_application_crypto::RuntimeAppPublic;
		let Some(key) = self.index_of(id).and_then(|index| self.key(index)) else { return false };
		key.verify(&pq::signing_payload(round, self.set_id, message), signature)
	}
}

/// Whether `pq_justification` holds the post-quantum signature of each precommit of
/// `justification`, for the set of `voters`.
pub(crate) fn verify_justification<Block: BlockT>(
	voters: &PqVoters,
	justification: &GrandpaJustification<Block>,
	pq_justification: &pq::PqJustification,
) -> bool {
	pq::verify_justification(
		voters.set_id,
		|id| voters.index_of(id).and_then(|index| voters.key(index)),
		&justification.justification,
		pq_justification,
	)
}

/// A `/grandpa-pq/1` message.
#[derive(Debug, Encode, Decode)]
pub(super) enum PqGossipMessage<Block: BlockT> {
	/// The post-quantum signature of a vote.
	Vote(pq::PqVote<Block::Hash, NumberFor<Block>>),
	/// A commit with the post-quantum signatures of its precommits.
	Commit(PqFullCommit<Block>),
	/// A catch-up with the post-quantum signatures of its votes, sent to the peer that asked.
	CatchUp(PqFullCatchUp<Block>),
}

/// A commit of round `round` in set `set_id`, and the post-quantum signature of each of its
/// precommits, in their order.
#[derive(Debug, Encode, Decode)]
pub(super) struct PqFullCommit<Block: BlockT> {
	pub(super) round: Round,
	pub(super) set_id: SetId,
	pub(super) commit: CompactCommit<Block::Header>,
	pub(super) signatures: Vec<pq::AuthoritySignature>,
}

/// A catch-up in set `set_id`, and the post-quantum signature of each of its prevotes and
/// precommits, in their order.
#[derive(Debug, Encode, Decode)]
pub(super) struct PqFullCatchUp<Block: BlockT> {
	pub(super) set_id: SetId,
	pub(super) catch_up: CatchUp<Block::Header>,
	pub(super) prevote_signatures: Vec<pq::AuthoritySignature>,
	pub(super) precommit_signatures: Vec<pq::AuthoritySignature>,
}

/// The post-quantum signatures of the votes of the last completed round of a set in phase
/// `Required`, with each voter's index, kept on disk for the catch-ups this node sends.
#[derive(Debug, Encode, Decode)]
pub(crate) struct PqCompletedRound<Block: BlockT> {
	pub(crate) set_id: SetIdNumber,
	pub(crate) round: RoundNumber,
	pub(crate) votes: Vec<(u32, Message<Block::Header>, pq::AuthoritySignature)>,
}

impl<Block: BlockT> PqCompletedRound<Block> {
	fn signature(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: &Message<Block::Header>,
	) -> Option<&pq::AuthoritySignature> {
		if (self.set_id, self.round) != (set_id, round) {
			return None;
		}
		self.votes
			.iter()
			.find(|(i, m, _)| *i == index && m == message)
			.map(|(_, _, s)| s)
	}
}

/// A commit or catch-up of a set in phase `Required` that passed both signature checks.
pub(crate) enum PqGlobal<Block: BlockT> {
	Commit { round: Round, set_id: SetId, commit: CompactCommit<Block::Header>, sender: PeerId },
	CatchUp { catch_up: CatchUp<Block::Header>, sender: PeerId },
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Stage {
	Propose,
	Prevote,
	Precommit,
}

impl Stage {
	fn of<H, N>(message: &finality_grandpa::Message<H, N>) -> Self {
		match message {
			finality_grandpa::Message::PrimaryPropose(_) => Stage::Propose,
			finality_grandpa::Message::Prevote(_) => Stage::Prevote,
			finality_grandpa::Message::Precommit(_) => Stage::Precommit,
		}
	}
}

/// What a classical vote got from the post-quantum side by the time its round left the pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unpaired {
	/// No post-quantum vote of its voter and stage.
	Missing,
	/// Only post-quantum votes of its voter and stage with another message.
	Mismatch,
}

impl Unpaired {
	fn label(self) -> &'static str {
		match self {
			Unpaired::Missing => "missing",
			Unpaired::Mismatch => "mismatch",
		}
	}
}

/// A classical vote in the pairing.
struct Classical<Block: BlockT> {
	message: Message<Block::Header>,
	at: Instant,
	paired: bool,
	/// A vote of another voter, which the metrics count.
	counted: bool,
	/// Under phase `Required`, the vote until a post-quantum vote with its message arrives.
	held: Option<SignedMessage<Block::Header>>,
}

/// The votes of one voter and stage in a round, at most two of each kind. Two votes with different
/// messages are an equivocation, and its proof needs both. A third adds nothing.
struct Seen<Block: BlockT> {
	classical: Vec<Classical<Block>>,
	/// Post-quantum votes, with their signatures and arrival times.
	pq: Vec<(Message<Block::Header>, pq::AuthoritySignature, Instant)>,
}

impl<Block: BlockT> Default for Seen<Block> {
	fn default() -> Self {
		Seen { classical: Vec::new(), pq: Vec::new() }
	}
}

/// What the pairing did with a classical vote.
#[derive(Debug, PartialEq, Eq)]
enum ClassicalNoted {
	/// A post-quantum vote with its message is in; `first` the first time the vote is noted.
	Paired { first: bool },
	/// Kept until a post-quantum vote with its message arrives.
	Waiting,
	/// Not kept: from a round that left the pairing, or a third message of its voter and stage.
	Dropped,
}

/// What the pairing did with a post-quantum vote.
struct PqNoted<Block: BlockT> {
	/// The time since the counted classical vote it matched.
	delay: Option<Duration>,
	/// The classical vote it matched, held until now.
	released: Option<SignedMessage<Block::Header>>,
}

/// Classical and post-quantum votes of the recent rounds, by voter index and stage.
struct Pairing<Block: BlockT> {
	rounds: BTreeMap<(SetIdNumber, RoundNumber), HashMap<(u32, Stage), Seen<Block>>>,
	/// Rounds before this one have left the pairing.
	floor: (SetIdNumber, RoundNumber),
}

impl<Block: BlockT> Pairing<Block> {
	fn new() -> Self {
		Pairing { rounds: BTreeMap::new(), floor: (0, 0) }
	}

	fn seen(
		&mut self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: &Message<Block::Header>,
	) -> Option<&mut Seen<Block>> {
		if (set_id, round) < self.floor {
			return None;
		}
		Some(
			self.rounds
				.entry((set_id, round))
				.or_default()
				.entry((index, Stage::of(message)))
				.or_default(),
		)
	}

	/// Notes a classical vote, which `held` holds under phase `Required`.
	fn note_classical(
		&mut self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: Message<Block::Header>,
		at: Instant,
		counted: bool,
		held: Option<SignedMessage<Block::Header>>,
	) -> ClassicalNoted {
		let Some(seen) = self.seen(set_id, round, index, &message) else {
			return ClassicalNoted::Dropped;
		};
		if let Some(classical) = seen.classical.iter_mut().find(|c| c.message == message) {
			if classical.paired {
				return ClassicalNoted::Paired { first: false };
			}
			classical.held = held;
			return ClassicalNoted::Waiting;
		}
		if seen.classical.len() >= 2 {
			return ClassicalNoted::Dropped;
		}
		let paired = seen.pq.iter().any(|(m, _, _)| *m == message);
		let held = if paired { None } else { held };
		seen.classical.push(Classical { message, at, paired, counted, held });
		if paired {
			ClassicalNoted::Paired { first: true }
		} else {
			ClassicalNoted::Waiting
		}
	}

	/// Notes a post-quantum vote with a valid signature.
	fn note_pq(
		&mut self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: Message<Block::Header>,
		signature: pq::AuthoritySignature,
		at: Instant,
	) -> PqNoted<Block> {
		let mut noted = PqNoted { delay: None, released: None };
		let Some(seen) = self.seen(set_id, round, index, &message) else { return noted };
		if seen.pq.len() >= 2 || seen.pq.iter().any(|(m, _, _)| *m == message) {
			return noted;
		}
		if let Some(classical) =
			seen.classical.iter_mut().find(|c| !c.paired && c.message == message)
		{
			classical.paired = true;
			if classical.counted {
				noted.delay = Some(at.saturating_duration_since(classical.at));
			}
			noted.released = classical.held.take();
		}
		seen.pq.push((message, signature, at));
		noted
	}

	/// The post-quantum signature of `message` by voter `index` in round `round`.
	fn signature(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: &Message<Block::Header>,
	) -> Option<&pq::AuthoritySignature> {
		self.rounds
			.get(&(set_id, round))?
			.get(&(index, Stage::of(message)))?
			.pq
			.iter()
			.find(|(m, _, _)| m == message)
			.map(|(_, signature, _)| signature)
	}

	/// Removes the rounds before round `round` of set `set_id`. Returns the voter index of each
	/// of their counted classical votes that no post-quantum vote matched.
	fn prune(&mut self, set_id: SetIdNumber, round: RoundNumber) -> Vec<(u32, Unpaired)> {
		if (set_id, round) <= self.floor {
			return Vec::new();
		}
		self.floor = (set_id, round);
		let kept = self.rounds.split_off(&self.floor);
		std::mem::replace(&mut self.rounds, kept)
			.into_values()
			.flat_map(|votes| votes.into_iter())
			.flat_map(|((index, _), seen)| {
				let unpaired =
					if seen.pq.is_empty() { Unpaired::Missing } else { Unpaired::Mismatch };
				seen.classical
					.into_iter()
					.filter(|c| c.counted && !c.paired)
					.map(move |_| (index, unpaired))
			})
			.collect()
	}
}

/// Prometheus metrics of `/grandpa-pq/1`.
#[derive(Clone)]
pub(crate) struct PqMetrics {
	votes: CounterVec<U64>,
	pairs: CounterVec<U64>,
	failures: CounterVec<U64>,
	pairing_delay: Histogram,
	global: CounterVec<U64>,
}

impl PqMetrics {
	pub(crate) fn register(registry: &Registry) -> Result<Self, PrometheusError> {
		Ok(Self {
			votes: register(
				CounterVec::new(
					Opts::new(
						"substrate_finality_grandpa_pq_votes_total",
						"Post-quantum vote signature checks, by result",
					),
					&["result"],
				)?,
				registry,
			)?,
			pairs: register(
				CounterVec::new(
					Opts::new(
						"substrate_finality_grandpa_pq_pairs_total",
						"Classical votes of other voters, by whether a post-quantum vote with \
						 the same message arrived",
					),
					&["result"],
				)?,
				registry,
			)?,
			failures: register(
				CounterVec::new(
					Opts::new(
						"substrate_finality_grandpa_pq_failures_total",
						"Invalid post-quantum votes and unpaired classical votes, by voter index \
						 in the authority list",
					),
					&["voter", "reason"],
				)?,
				registry,
			)?,
			pairing_delay: register(
				Histogram::with_opts(
					HistogramOpts::new(
						"substrate_finality_grandpa_pq_pairing_delay_seconds",
						"Time from a classical vote to the post-quantum vote with its message, \
						 zero when the post-quantum vote came first",
					)
					.buckets(exponential_buckets(0.001, 2.0, 14)?),
				)?,
				registry,
			)?,
			global: register(
				CounterVec::new(
					Opts::new(
						"substrate_finality_grandpa_pq_global_total",
						"Checks of commits and catch-ups with post-quantum signatures, by kind and \
						 result",
					),
					&["kind", "result"],
				)?,
				registry,
			)?,
		})
	}
}

/// The set the voter is in, its post-quantum voters, and its classical voter set.
struct CurrentSet {
	set_id: SetIdNumber,
	voters: Option<Arc<PqVoters>>,
	voter_set: Arc<VoterSet<AuthorityId>>,
}

/// A message that passed [`PqGossipValidator::check`], with its topic.
#[derive(Debug, PartialEq, Eq)]
enum Checked<Hash> {
	Vote(Hash),
	Commit(Hash),
	CatchUp(Hash),
}

/// The `/grandpa-pq/1` gossip validator. Admits a message when the local view of `/grandpa/1`
/// admits a message of its kind, round and set, the set is in phase `Shadow` or above (`Required`
/// for a catch-up), and every signature in it verifies. Sends what `/grandpa/1` sends a peer.
pub(super) struct PqGossipValidator<Block: BlockT> {
	classical: Arc<GossipValidator<Block>>,
	current: RwLock<Option<CurrentSet>>,
	pairing: Mutex<Pairing<Block>>,
	/// Under phase `Required`, the voter's round streams, which take the votes the pairing
	/// releases.
	rounds: Mutex<
		BTreeMap<(SetIdNumber, RoundNumber), TracingUnboundedSender<SignedMessage<Block::Header>>>,
	>,
	/// Under phase `Required`, the voter's global stream, which takes commits and catch-ups.
	global: Mutex<Option<(SetIdNumber, TracingUnboundedSender<PqGlobal<Block>>)>>,
	completed: Mutex<Option<PqCompletedRound<Block>>>,
	next_rebroadcast: Mutex<Instant>,
	reports: TracingUnboundedSender<PeerReport>,
	metrics: Option<PqMetrics>,
}

impl<Block: BlockT> PqGossipValidator<Block> {
	pub(super) fn new(
		classical: Arc<GossipValidator<Block>>,
		prometheus_registry: Option<&Registry>,
	) -> (Self, TracingUnboundedReceiver<PeerReport>) {
		let metrics = prometheus_registry.and_then(|registry| {
			PqMetrics::register(registry)
				.map_err(|e| debug!(target: LOG_TARGET, "Failed to register PQ metrics: {e}"))
				.ok()
		});
		let (reports, rx) = tracing_unbounded("mpsc_grandpa_pq_gossip_validator", 100_000);
		let validator = PqGossipValidator {
			classical,
			current: RwLock::new(None),
			pairing: Mutex::new(Pairing::new()),
			rounds: Mutex::new(BTreeMap::new()),
			global: Mutex::new(None),
			completed: Mutex::new(None),
			next_rebroadcast: Mutex::new(Instant::now() + REBROADCAST_AFTER),
			reports,
			metrics,
		};
		(validator, rx)
	}

	/// Notes the set the voter is in.
	fn note_set(
		&self,
		set_id: SetIdNumber,
		voters: Option<Arc<PqVoters>>,
		voter_set: Arc<VoterSet<AuthorityId>>,
	) {
		let mut current = self.current.write();
		if current.as_ref().map_or(true, |current| current.set_id != set_id) {
			match voters.as_ref().map(|voters| voters.phase) {
				Some(phase) if phase >= PqPhase::Required => info!(
					target: LOG_TARGET,
					"👴 Set {set_id} counts votes only with their post-quantum signatures",
				),
				Some(phase) => debug!(
					target: LOG_TARGET,
					"Set {set_id} has post-quantum votes in phase {phase:?}",
				),
				None => {},
			}
		}
		*current = Some(CurrentSet { set_id, voters, voter_set });
	}

	/// Notes the start of round `round` of set `set_id`. Rounds older than [`PAIRING_ROUNDS`]
	/// leave the pairing.
	fn note_round(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
		voters: Option<Arc<PqVoters>>,
		voter_set: Arc<VoterSet<AuthorityId>>,
	) {
		self.note_set(set_id, voters, voter_set);
		let floor = (set_id, round.saturating_sub(PAIRING_ROUNDS));
		{
			let mut rounds = self.rounds.lock();
			let kept = rounds.split_off(&floor);
			*rounds = kept;
		}
		let unpaired = self.pairing.lock().prune(floor.0, floor.1);
		for (index, unpaired) in unpaired {
			debug!(
				target: LOG_TARGET,
				"Classical vote of voter {index} in set {set_id} had no post-quantum vote: {}",
				unpaired.label(),
			);
			if let Some(metrics) = &self.metrics {
				metrics.pairs.with_label_values(&[unpaired.label()]).inc();
				metrics
					.failures
					.with_label_values(&[&index.to_string(), unpaired.label()])
					.inc();
			}
		}
	}

	/// Notes the classical vote `signed` of round `round`, of another voter if `counted`. Returns
	/// whether the vote goes to the voter now.
	fn note_classical(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		signed: &SignedMessage<Block::Header>,
		counted: bool,
	) -> bool {
		let Some(index) = voters.index_of(&signed.id) else { return !voters.required() };
		let held = voters.required().then(|| signed.clone());
		let noted = self.pairing.lock().note_classical(
			voters.set_id,
			round,
			index,
			signed.message.clone(),
			Instant::now(),
			counted,
			held,
		);
		match noted {
			ClassicalNoted::Paired { first } => {
				if first && counted {
					self.note_paired(Duration::ZERO);
				}
				true
			},
			ClassicalNoted::Waiting | ClassicalNoted::Dropped => !voters.required(),
		}
	}

	/// Notes a post-quantum vote with a valid signature, and passes on the classical vote it
	/// releases.
	fn note_pq(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
		index: u32,
		message: Message<Block::Header>,
		signature: pq::AuthoritySignature,
	) {
		let noted =
			self.pairing
				.lock()
				.note_pq(set_id, round, index, message, signature, Instant::now());
		if let Some(delay) = noted.delay {
			self.note_paired(delay);
		}
		if let Some(signed) = noted.released {
			if let Some(round) = self.rounds.lock().get(&(set_id, round)) {
				let _ = round.unbounded_send(signed);
			}
		}
	}

	fn note_paired(&self, delay: Duration) {
		if let Some(metrics) = &self.metrics {
			metrics.pairs.with_label_values(&["paired"]).inc();
			metrics.pairing_delay.observe(delay.as_secs_f64());
		}
	}

	fn note_vote(&self, result: &str, index: u32) {
		if let Some(metrics) = &self.metrics {
			metrics.votes.with_label_values(&[result]).inc();
			if result == "invalid" {
				metrics.failures.with_label_values(&[&index.to_string(), result]).inc();
			}
		}
	}

	fn note_global(&self, kind: &str, result: &str) {
		if let Some(metrics) = &self.metrics {
			metrics.global.with_label_values(&[kind, result]).inc();
		}
	}

	fn report(&self, who: PeerId, cost_benefit: ReputationChange) {
		let _ = self.reports.unbounded_send(PeerReport { who, cost_benefit });
	}

	/// The post-quantum voters and classical voter set of set `set_id`, if it is the current set
	/// and in phase `Shadow` or above.
	fn voters(&self, set_id: SetIdNumber) -> Option<(Arc<PqVoters>, Arc<VoterSet<AuthorityId>>)> {
		let current = self.current.read();
		let current = current.as_ref().filter(|current| current.set_id == set_id)?;
		Some((current.voters.clone()?, current.voter_set.clone()))
	}

	/// The topic of a valid message from `who`, else the cost to `who` if any.
	fn check(
		&self,
		who: &PeerId,
		data: &[u8],
	) -> Result<Checked<Block::Hash>, Option<ReputationChange>> {
		let message = PqGossipMessage::<Block>::decode_all(&mut &data[..]).map_err(|e| {
			debug!(target: LOG_TARGET, "Error decoding post-quantum message: {e}");
			let len = std::cmp::min(i32::MAX as usize, data.len()) as i32;
			Some(Misbehavior::UndecodablePacket(len).cost())
		})?;
		match message {
			PqGossipMessage::Vote(vote) => self.check_vote(vote).map(Checked::Vote),
			PqGossipMessage::Commit(full) => self.check_commit(who, full).map(Checked::Commit),
			PqGossipMessage::CatchUp(full) => self.check_catch_up(who, full).map(Checked::CatchUp),
		}
	}

	fn check_vote(
		&self,
		vote: pq::PqVote<Block::Hash, NumberFor<Block>>,
	) -> Result<Block::Hash, Option<ReputationChange>> {
		match self.classical.consider_vote(Round(vote.round), SetId(vote.set_id)) {
			Consider::Accept => {},
			Consider::RejectPast => return Err(Some(cost::PAST_REJECTION)),
			Consider::RejectFuture => return Err(Some(Misbehavior::FutureMessage.cost())),
			Consider::RejectOutOfScope => return Err(Some(Misbehavior::OutOfScopeMessage.cost())),
		}
		// The set is in phase `Off`, or the voter has not reached it yet.
		let Some((voters, _)) = self.voters(vote.set_id) else { return Err(None) };
		let Some(key) = voters.key(vote.index) else {
			self.note_vote("unknown_voter", vote.index);
			return Err(Some(cost::UNKNOWN_VOTER));
		};
		if !vote.verify(key) {
			debug!(
				target: LOG_TARGET,
				"Bad post-quantum signature of voter {} in round {} of set {}",
				vote.index,
				vote.round,
				vote.set_id,
			);
			self.note_vote("invalid", vote.index);
			return Err(Some(cost::BAD_SIGNATURE));
		}
		self.note_vote("valid", vote.index);
		let topic = round_topic::<Block>(vote.round, vote.set_id);
		self.note_pq(vote.set_id, vote.round, vote.index, vote.message, vote.signature);
		Ok(topic)
	}

	fn check_commit(
		&self,
		who: &PeerId,
		full: PqFullCommit<Block>,
	) -> Result<Block::Hash, Option<ReputationChange>> {
		let PqFullCommit { round, set_id, commit, signatures } = full;
		match self.classical.consider_global(set_id, commit.target_number) {
			Consider::Accept => {},
			Consider::RejectPast => return Err(Some(cost::PAST_REJECTION)),
			Consider::RejectFuture => return Err(Some(Misbehavior::FutureMessage.cost())),
			Consider::RejectOutOfScope => return Err(Some(Misbehavior::OutOfScopeMessage.cost())),
		}
		let Some((voters, voter_set)) = self.voters(set_id.0) else { return Err(None) };
		if commit.precommits.is_empty() ||
			commit.precommits.len() != commit.auth_data.len() ||
			commit.precommits.len() != signatures.len()
		{
			return Err(Some(cost::MALFORMED_COMMIT));
		}
		// The classical signatures first, so a commit that fails them costs no ML-DSA verification.
		check_compact_commit::<Block>(&commit, &voter_set, round, set_id, None).map_err(Some)?;
		let messages: Vec<_> = commit
			.precommits
			.iter()
			.map(|precommit| finality_grandpa::Message::Precommit(precommit.clone()))
			.collect();
		for (i, ((message, (_, id)), signature)) in
			messages.iter().zip(&commit.auth_data).zip(&signatures).enumerate()
		{
			if !voters.verify(round.0, id, message, signature) {
				debug!(target: LOG_TARGET, "Bad post-quantum commit signature of {id}");
				self.note_global("commit", "invalid");
				// Every classical signature, then the PQ ones up to this one.
				let signatures_checked = (commit.precommits.len() + i) as i32;
				return Err(Some(
					Misbehavior::BadCommitMessage {
						signatures_checked,
						blocks_loaded: 0,
						equivocations_caught: 0,
					}
					.cost(),
				));
			}
		}
		self.note_global("commit", "valid");
		for ((message, (_, id)), signature) in
			messages.into_iter().zip(&commit.auth_data).zip(signatures)
		{
			if let Some(index) = voters.index_of(id) {
				self.note_pq(set_id.0, round.0, index, message, signature);
			}
		}
		// Noted in the pairing in every phase. Only under `Required` does the voter wait for
		// PQ-checked commits.
		if voters.required() {
			self.send_global(set_id.0, PqGlobal::Commit { round, set_id, commit, sender: *who });
		}
		Ok(global_topic::<Block>(set_id.0))
	}

	fn check_catch_up(
		&self,
		who: &PeerId,
		full: PqFullCatchUp<Block>,
	) -> Result<Block::Hash, Option<ReputationChange>> {
		let PqFullCatchUp { set_id, catch_up, prevote_signatures, precommit_signatures } = full;
		if !self.classical.catch_up_expected(who, set_id, catch_up.round_number) {
			return Err(Some(Misbehavior::OutOfScopeMessage.cost()));
		}
		// A PQ catch-up only matters where the voter waits for PQ signatures. Below `Required`
		// the classical catch-up is enough.
		let Some((voters, voter_set)) =
			self.voters(set_id.0).filter(|(voters, _)| voters.required())
		else {
			return Err(None);
		};
		if catch_up.prevotes.is_empty() ||
			catch_up.precommits.is_empty() ||
			catch_up.prevotes.len() != prevote_signatures.len() ||
			catch_up.precommits.len() != precommit_signatures.len()
		{
			return Err(Some(cost::MALFORMED_CATCH_UP));
		}
		// The classical signatures first, so a catch-up that fails them costs no ML-DSA
		// verification.
		check_catch_up::<Block>(&catch_up, &voter_set, set_id, None).map_err(Some)?;
		let round = catch_up.round_number;
		let votes: Vec<_> = catch_up
			.prevotes
			.iter()
			.map(|v| (&v.id, finality_grandpa::Message::Prevote(v.prevote.clone())))
			.zip(prevote_signatures)
			.chain(
				catch_up
					.precommits
					.iter()
					.map(|v| (&v.id, finality_grandpa::Message::Precommit(v.precommit.clone())))
					.zip(precommit_signatures),
			)
			.collect();
		let signatures_checked = votes.len();
		for (i, ((id, message), signature)) in votes.iter().enumerate() {
			if !voters.verify(round, id, message, signature) {
				debug!(target: LOG_TARGET, "Bad post-quantum catch-up signature of {id}");
				self.note_global("catch_up", "invalid");
				let signatures_checked = (signatures_checked + i) as i32;
				return Err(Some(Misbehavior::BadCatchUpMessage { signatures_checked }.cost()));
			}
		}
		self.note_global("catch_up", "valid");
		for ((id, message), signature) in votes {
			if let Some(index) = voters.index_of(id) {
				self.note_pq(set_id.0, round, index, message, signature);
			}
		}
		self.send_global(set_id.0, PqGlobal::CatchUp { catch_up, sender: *who });
		Ok(global_topic::<Block>(set_id.0))
	}

	fn send_global(&self, set_id: SetIdNumber, message: PqGlobal<Block>) {
		if let Some((_, global)) = self.global.lock().as_ref().filter(|(id, _)| *id == set_id) {
			let _ = global.unbounded_send(message);
		}
	}

	/// The post-quantum signatures of `votes`, of `(id, message)` in round `round`.
	fn signatures<'a>(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		votes: impl Iterator<Item = (&'a AuthorityId, Message<Block::Header>)>,
	) -> Option<Vec<pq::AuthoritySignature>> {
		let pairing = self.pairing.lock();
		let completed = self.completed.lock();
		votes
			.map(|(id, message)| {
				let index = voters.index_of(id)?;
				pairing
					.signature(voters.set_id, round, index, &message)
					.or_else(|| {
						completed.as_ref()?.signature(voters.set_id, round, index, &message)
					})
					.cloned()
			})
			.collect()
	}

	/// The post-quantum signatures of the two votes `first` and `second` of voter `id` in round
	/// `round`.
	fn equivocation_signatures(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		id: &AuthorityId,
		first: Message<Block::Header>,
		second: Message<Block::Header>,
	) -> Option<(pq::AuthoritySignature, pq::AuthoritySignature)> {
		let mut signatures =
			self.signatures(voters, round, [(id, first), (id, second)].into_iter())?;
		let second = signatures.pop()?;
		Some((signatures.pop()?, second))
	}

	/// The `/grandpa-pq/1` message of `commit`, if every precommit has its post-quantum
	/// signature.
	fn commit_message(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		commit: &CompactCommit<Block::Header>,
	) -> Option<Vec<u8>> {
		let votes = commit.precommits.iter().zip(&commit.auth_data).map(|(precommit, (_, id))| {
			(id, finality_grandpa::Message::Precommit(precommit.clone()))
		});
		let signatures = self.signatures(voters, round, votes)?;
		let full = PqFullCommit {
			round: Round(round),
			set_id: SetId(voters.set_id),
			commit: commit.clone(),
			signatures,
		};
		Some(PqGossipMessage::<Block>::Commit(full).encode())
	}

	/// The `/grandpa-pq/1` reply to a catch-up request that `/grandpa/1` answered with `reply`.
	fn catch_up_message(&self, reply: &CatchUpReply<Block>) -> Option<Vec<u8>> {
		let (voters, _) = self.voters(reply.set_id.0).filter(|(voters, _)| voters.required())?;
		let catch_up = &reply.catch_up;
		let round = catch_up.round_number;
		let prevote_signatures = self.signatures(
			&voters,
			round,
			catch_up
				.prevotes
				.iter()
				.map(|v| (&v.id, finality_grandpa::Message::Prevote(v.prevote.clone()))),
		)?;
		let precommit_signatures = self.signatures(
			&voters,
			round,
			catch_up
				.precommits
				.iter()
				.map(|v| (&v.id, finality_grandpa::Message::Precommit(v.precommit.clone()))),
		)?;
		let full = PqFullCatchUp {
			set_id: reply.set_id,
			catch_up: catch_up.clone(),
			prevote_signatures,
			precommit_signatures,
		};
		Some(PqGossipMessage::<Block>::CatchUp(full).encode())
	}

	/// Notes completed round `round` with `votes`. Returns its encoded [`PqCompletedRound`] to
	/// persist under phase `Required`.
	fn note_completed(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		votes: &[SignedMessage<Block::Header>],
	) -> Option<Vec<u8>> {
		if !voters.required() {
			return None;
		}
		let votes = {
			let pairing = self.pairing.lock();
			let completed = self.completed.lock();
			votes
				.iter()
				.filter_map(|vote| {
					let index = voters.index_of(&vote.id)?;
					let signature = pairing
						.signature(voters.set_id, round, index, &vote.message)
						.or_else(|| {
						completed.as_ref()?.signature(voters.set_id, round, index, &vote.message)
					})?;
					Some((index, vote.message.clone(), signature.clone()))
				})
				.collect()
		};
		let completed = PqCompletedRound { set_id: voters.set_id, round, votes };
		let encoded = completed.encode();
		*self.completed.lock() = Some(completed);
		Some(encoded)
	}
}

/// The first fields of a [`PqGossipMessage::Commit`].
#[derive(Decode)]
struct CommitPrefix<Block: BlockT> {
	_round: Round,
	set_id: SetId,
	_target_hash: Block::Hash,
	target_number: NumberFor<Block>,
}

/// The variant index of an encoded [`PqGossipMessage`], and for a commit its set and target.
fn peek<Block: BlockT>(data: &[u8]) -> Option<(u8, Option<CommitPrefix<Block>>)> {
	let (&variant, mut rest) = data.split_first()?;
	let prefix =
		if variant == 1 { Some(CommitPrefix::<Block>::decode(&mut rest).ok()?) } else { None };
	Some((variant, prefix))
}

impl<Block: BlockT> Validator<Block> for PqGossipValidator<Block> {
	fn validate(
		&self,
		context: &mut dyn ValidatorContext<Block>,
		who: &PeerId,
		data: &[u8],
	) -> ValidationResult<Block::Hash> {
		match self.check(who, data) {
			Ok(Checked::Vote(topic)) => {
				self.report(*who, benefit::ROUND_MESSAGE);
				context.broadcast_message(topic, data.to_vec(), false);
				ValidationResult::ProcessAndKeep(topic)
			},
			Ok(Checked::Commit(topic)) => {
				self.report(*who, benefit::BASIC_VALIDATED_COMMIT);
				context.broadcast_message(topic, data.to_vec(), false);
				ValidationResult::ProcessAndKeep(topic)
			},
			Ok(Checked::CatchUp(topic)) => {
				self.report(*who, benefit::BASIC_VALIDATED_CATCH_UP);
				ValidationResult::ProcessAndDiscard(topic)
			},
			Err(cost) => {
				if let Some(cost) = cost {
					self.report(*who, cost);
				}
				ValidationResult::Discard
			},
		}
	}

	fn message_allowed<'a>(
		&'a self,
	) -> Box<dyn FnMut(&PeerId, MessageIntent, &Block::Hash, &[u8]) -> bool + 'a> {
		let do_rebroadcast = {
			let mut next = self.next_rebroadcast.lock();
			let now = Instant::now();
			if now >= *next {
				*next = now + REBROADCAST_AFTER;
				true
			} else {
				false
			}
		};
		Box::new(move |who, intent, topic, data| {
			if let MessageIntent::PeriodicRebroadcast = intent {
				return do_rebroadcast;
			}
			match peek::<Block>(data) {
				Some((0, _)) => self.classical.vote_allowed(who, intent, topic),
				Some((1, Some(commit))) => {
					self.classical.commit_allowed(who, intent, commit.set_id, commit.target_number)
				},
				_ => false,
			}
		})
	}

	fn message_expired<'a>(&'a self) -> Box<dyn FnMut(Block::Hash, &[u8]) -> bool + 'a> {
		Box::new(move |topic, data| match peek::<Block>(data) {
			Some((0, _)) => !self.classical.round_topic_live(&topic),
			Some((1, Some(commit))) => {
				!self.classical.commit_live(commit.set_id, commit.target_number)
			},
			_ => true,
		})
	}
}

/// A local vote to sign with the post-quantum key of voter `index`.
struct PqSigning<Block: BlockT> {
	voters: Arc<PqVoters>,
	round: RoundNumber,
	index: u32,
	message: Message<Block::Header>,
}

/// Work for the `grandpa-pq` task.
enum PqCommand<Block: BlockT> {
	Sign(PqSigning<Block>),
	Gossip { topic: Block::Hash, message: Vec<u8> },
}

/// The voter's side of `/grandpa-pq/1`.
pub(crate) struct PqHandle<Block: BlockT> {
	validator: Arc<PqGossipValidator<Block>>,
	commands: TracingUnboundedSender<PqCommand<Block>>,
}

impl<Block: BlockT> Clone for PqHandle<Block> {
	fn clone(&self) -> Self {
		PqHandle { validator: self.validator.clone(), commands: self.commands.clone() }
	}
}

impl<Block: BlockT> PqHandle<Block> {
	/// Notes the set the voter is in.
	pub(super) fn note_set(
		&self,
		set_id: SetIdNumber,
		voters: Option<Arc<PqVoters>>,
		voter_set: Arc<VoterSet<AuthorityId>>,
	) {
		self.validator.note_set(set_id, voters, voter_set)
	}

	/// Notes the start of round `round` of set `set_id`.
	pub(super) fn note_round(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
		voters: Option<Arc<PqVoters>>,
		voter_set: Arc<VoterSet<AuthorityId>>,
	) {
		self.validator.note_round(set_id, round, voters, voter_set)
	}

	/// Notes the classical vote `signed` of round `round`, of another voter if `counted`.
	/// Returns whether it goes to the voter now; under phase `Required` it otherwise goes to
	/// [`Self::released_votes`] once paired.
	pub(super) fn note_classical(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		signed: &SignedMessage<Block::Header>,
		counted: bool,
	) -> bool {
		self.validator.note_classical(voters, round, signed, counted)
	}

	/// The votes of round `round` of set `set_id` that the pairing releases.
	pub(super) fn released_votes(
		&self,
		set_id: SetIdNumber,
		round: RoundNumber,
	) -> TracingUnboundedReceiver<SignedMessage<Block::Header>> {
		let (tx, rx) = tracing_unbounded("mpsc_grandpa_pq_released_votes", 100_000);
		self.validator.rounds.lock().insert((set_id, round), tx);
		rx
	}

	/// The commits and catch-ups of set `set_id` that pass both signature checks.
	pub(super) fn global_messages(
		&self,
		set_id: SetIdNumber,
	) -> TracingUnboundedReceiver<PqGlobal<Block>> {
		let (tx, rx) = tracing_unbounded("mpsc_grandpa_pq_global", 100_000);
		*self.validator.global.lock() = Some((set_id, tx));
		rx
	}

	/// Queues the local vote `message` of `id` in round `round` for its post-quantum signature.
	pub(super) fn sign(
		&self,
		voters: &Arc<PqVoters>,
		round: RoundNumber,
		id: &AuthorityId,
		message: Message<Block::Header>,
	) {
		let Some(index) = voters.index_of(id) else { return };
		let signing = PqSigning { voters: voters.clone(), round, index, message };
		let _ = self.commands.unbounded_send(PqCommand::Sign(signing));
	}

	/// Gossips `commit` of round `round` with the post-quantum signatures of its precommits, if
	/// the pairing has them all.
	pub(super) fn gossip_commit(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		commit: &CompactCommit<Block::Header>,
	) {
		match self.validator.commit_message(voters, round, commit) {
			Some(message) => {
				let topic = global_topic::<Block>(voters.set_id);
				let _ = self.commands.unbounded_send(PqCommand::Gossip { topic, message });
			},
			None => debug!(
				target: LOG_TARGET,
				"Commit of round {round} in set {} lacks post-quantum signatures",
				voters.set_id,
			),
		}
	}

	/// The post-quantum justification of `commit` of round `round`, if the pairing has the
	/// signature of each precommit.
	pub(crate) fn justification(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		commit: &Commit<Block::Header>,
	) -> Option<pq::PqJustification> {
		let votes = commit.precommits.iter().map(|signed| {
			(&signed.id, finality_grandpa::Message::Precommit(signed.precommit.clone()))
		});
		let signatures = self.validator.signatures(voters, round, votes)?;
		Some(pq::PqJustification { signatures })
	}

	/// The post-quantum signatures of the two votes `first` and `second` of voter `id` in round
	/// `round`.
	pub(crate) fn equivocation_signatures(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		id: &AuthorityId,
		first: Message<Block::Header>,
		second: Message<Block::Header>,
	) -> Option<(pq::AuthoritySignature, pq::AuthoritySignature)> {
		self.validator.equivocation_signatures(voters, round, id, first, second)
	}

	/// Notes completed round `round` with `votes`. Returns the encoded [`PqCompletedRound`] to
	/// persist under phase `Required`.
	pub(crate) fn note_completed(
		&self,
		voters: &PqVoters,
		round: RoundNumber,
		votes: &[SignedMessage<Block::Header>],
	) -> Option<Vec<u8>> {
		self.validator.note_completed(voters, round, votes)
	}

	pub(super) fn report(&self, who: PeerId, cost_benefit: ReputationChange) {
		self.validator.report(who, cost_benefit)
	}
}

/// Drives the `/grandpa-pq/1` gossip engine, signs the local votes and answers catch-up requests.
/// Ends when the voter drops its handles or the engine ends; the voter goes on without it.
pub(crate) struct PqWorker<Block: BlockT> {
	engine: GossipEngine<Block>,
	validator: Arc<PqGossipValidator<Block>>,
	commands: TracingUnboundedReceiver<PqCommand<Block>>,
	catch_up_replies: TracingUnboundedReceiver<CatchUpReply<Block>>,
	reports: TracingUnboundedReceiver<PeerReport>,
	keystore: Option<KeystorePtr>,
	/// The last set whose missing key was logged.
	missing_key_set: Option<SetIdNumber>,
}

impl<Block: BlockT> PqWorker<Block> {
	fn sign_and_gossip(&mut self, signing: PqSigning<Block>) {
		let PqSigning { voters, round, index, message } = signing;
		let (Some(keystore), Some(key)) = (&self.keystore, voters.key(index)) else { return };
		let payload = pq::signing_payload(round, voters.set_id, &message);
		let signature = match keystore.sign_with(
			pq::KEY_TYPE,
			pq::AuthorityId::CRYPTO_ID,
			key.as_ref(),
			&payload,
		) {
			Ok(Some(signature)) => signature,
			Ok(None) => {
				if self.missing_key_set != Some(voters.set_id) {
					self.missing_key_set = Some(voters.set_id);
					warn!(
						target: LOG_TARGET,
						"👴 Post-quantum GRANDPA key {key} not in the keystore; votes in set {} \
						 go without a post-quantum signature",
						voters.set_id,
					);
				}
				return;
			},
			Err(e) => {
				warn!(target: LOG_TARGET, "👴 Failed to sign post-quantum GRANDPA vote: {e}");
				return;
			},
		};
		// Attacker build: one flipped byte makes the PQ vote signature invalid while it still
		// decodes, so receivers reach the signature check and count `invalid`. The flip is applied
		// before the decode below, which then still succeeds. The classical vote is left alone, so
		// under `Shadow` finality goes on and under `Required` this voter counts as absent.
		#[cfg(feature = "pq-attack")]
		let signature = {
			let mut signature = signature;
			if let Some(byte) = signature.last_mut() {
				*byte ^= 1;
			}
			signature
		};
		let signature = match pq::AuthoritySignature::decode(&mut &signature[..]) {
			Ok(signature) => signature,
			Err(e) => {
				warn!(target: LOG_TARGET, "👴 Malformed post-quantum GRANDPA signature: {e}");
				return;
			},
		};
		self.validator
			.note_pq(voters.set_id, round, index, message.clone(), signature.clone());
		let vote = pq::PqVote { round, set_id: voters.set_id, index, message, signature };
		let topic = round_topic::<Block>(round, voters.set_id);
		self.engine
			.gossip_message(topic, PqGossipMessage::<Block>::Vote(vote).encode(), false);
	}
}

impl<Block: BlockT> Future for PqWorker<Block> {
	type Output = ();

	fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
		let this = &mut *self;
		while let Poll::Ready(report) = this.reports.poll_next_unpin(cx) {
			let Some(PeerReport { who, cost_benefit }) = report else { return Poll::Ready(()) };
			this.engine.report(who, cost_benefit);
		}
		while let Poll::Ready(command) = this.commands.poll_next_unpin(cx) {
			match command {
				Some(PqCommand::Sign(signing)) => this.sign_and_gossip(signing),
				Some(PqCommand::Gossip { topic, message }) => {
					this.engine.gossip_message(topic, message, false)
				},
				None => return Poll::Ready(()),
			}
		}
		while let Poll::Ready(Some(reply)) = this.catch_up_replies.poll_next_unpin(cx) {
			match this.validator.catch_up_message(&reply) {
				Some(message) => this.engine.send_message(vec![reply.who], message),
				None => debug!(
					target: LOG_TARGET,
					"No post-quantum catch-up for round {} of set {}",
					reply.catch_up.round_number,
					reply.set_id.0,
				),
			}
		}
		if this.engine.poll_unpin(cx).is_ready() {
			warn!(target: LOG_TARGET, "👴 Post-quantum GRANDPA gossip engine ended");
			return Poll::Ready(());
		}
		Poll::Pending
	}
}

/// Builds `/grandpa-pq/1` over the peer views and local view of `classical`. `completed` holds
/// the post-quantum signatures of the last completed round of an earlier run.
pub(super) fn pq_network<Block: BlockT, N: Network<Block>, S: Syncing<Block>>(
	service: N,
	sync: S,
	notification_service: Box<dyn NotificationService>,
	protocol: ProtocolName,
	classical: Arc<GossipValidator<Block>>,
	keystore: Option<KeystorePtr>,
	completed: Option<PqCompletedRound<Block>>,
	prometheus_registry: Option<&Registry>,
) -> (PqHandle<Block>, PqWorker<Block>) {
	let (catch_up_tx, catch_up_replies) = tracing_unbounded("mpsc_grandpa_pq_catch_ups", 100_000);
	classical.set_catch_up_replies(catch_up_tx);
	let (validator, reports) = PqGossipValidator::new(classical, prometheus_registry);
	let validator = Arc::new(validator);
	let mut engine =
		GossipEngine::new(service, sync, notification_service, protocol, validator.clone(), None);
	if let Some(completed) = completed {
		// Available to peers still in that round.
		let topic = round_topic::<Block>(completed.round, completed.set_id);
		for (index, message, signature) in &completed.votes {
			let vote = pq::PqVote {
				round: completed.round,
				set_id: completed.set_id,
				index: *index,
				message: message.clone(),
				signature: signature.clone(),
			};
			engine.register_gossip_message(topic, PqGossipMessage::<Block>::Vote(vote).encode());
		}
		*validator.completed.lock() = Some(completed);
	}
	let (commands_tx, commands) = tracing_unbounded("mpsc_grandpa_pq_commands", 100_000);
	let handle = PqHandle { validator: validator.clone(), commands: commands_tx };
	let worker = PqWorker {
		engine,
		validator,
		commands,
		catch_up_replies,
		reports,
		keystore,
		missing_key_set: None,
	};
	(handle, worker)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{
		authorities::AuthoritySet,
		communication::{gossip::GossipValidator, grandpa_protocol_name},
		environment::{SharedVoterSetState, VoterSetState},
	};
	use sc_network::config::Role;
	use sp_core::{crypto::UncheckedFrom, Pair, H256};
	use sp_keyring::Ed25519Keyring;
	use substrate_test_runtime_client::runtime::Block;

	type TestMessage = Message<<Block as BlockT>::Header>;
	type TestSigned = SignedMessage<<Block as BlockT>::Header>;

	fn prevote(number: u64) -> TestMessage {
		finality_grandpa::Message::Prevote(finality_grandpa::Prevote {
			target_hash: H256::repeat_byte(number as u8),
			target_number: number,
		})
	}

	fn precommit(number: u64) -> TestMessage {
		finality_grandpa::Message::Precommit(finality_grandpa::Precommit {
			target_hash: H256::repeat_byte(number as u8),
			target_number: number,
		})
	}

	fn pq_pair(byte: u8) -> pq::AuthorityPair {
		pq::AuthorityPair::from_seed_slice(&[byte; 64]).unwrap()
	}

	/// A signature the pairing stores without checking.
	fn any_signature() -> pq::AuthoritySignature {
		pq_pair(0).sign(b"any")
	}

	fn signed(message: TestMessage, id: AuthorityId) -> TestSigned {
		let signature = sp_consensus_grandpa::AuthoritySignature::unchecked_from([0; 64]);
		finality_grandpa::SignedMessage { message, signature, id }
	}

	fn ed25519_id(byte: u8) -> AuthorityId {
		AuthorityId::unchecked_from([byte; 32])
	}

	#[test]
	fn pairs_in_either_order() {
		let mut pairing = Pairing::<Block>::new();
		let start = Instant::now();
		let later = start + Duration::from_millis(30);
		let sig = any_signature();
		assert_eq!(
			pairing.note_classical(1, 5, 0, prevote(10), start, true, None),
			ClassicalNoted::Waiting
		);
		assert_eq!(
			pairing.note_pq(1, 5, 0, prevote(10), sig.clone(), later).delay,
			Some(later - start)
		);
		assert_eq!(pairing.note_pq(1, 5, 1, precommit(10), sig.clone(), start).delay, None);
		assert_eq!(
			pairing.note_classical(1, 5, 1, precommit(10), later, true, None),
			ClassicalNoted::Paired { first: true }
		);
		// A repeated vote pairs again but is not new.
		assert_eq!(pairing.note_pq(1, 5, 0, prevote(10), sig.clone(), later).delay, None);
		assert_eq!(
			pairing.note_classical(1, 5, 1, precommit(10), later, true, None),
			ClassicalNoted::Paired { first: false }
		);
		assert_eq!(pairing.signature(1, 5, 1, &precommit(10)), Some(&sig));
		assert_eq!(pairing.signature(1, 5, 1, &precommit(11)), None);
		assert!(pairing.prune(1, 6).is_empty());
		assert_eq!(pairing.signature(1, 5, 1, &precommit(10)), None);
	}

	#[test]
	fn unpaired_votes_leave_with_their_round() {
		let mut pairing = Pairing::<Block>::new();
		let at = Instant::now();
		let sig = any_signature();
		pairing.note_classical(1, 5, 0, prevote(10), at, true, None);
		pairing.note_classical(1, 5, 1, prevote(10), at, true, None);
		pairing.note_pq(1, 5, 1, prevote(11), sig.clone(), at);
		// Same voter and message, other stage.
		pairing.note_classical(1, 5, 2, prevote(10), at, true, None);
		pairing.note_pq(1, 5, 2, precommit(10), sig.clone(), at);
		// Not counted: the local voter's.
		pairing.note_classical(1, 5, 3, prevote(10), at, false, None);
		pairing.note_classical(1, 6, 0, prevote(10), at, true, None);

		let mut unpaired = pairing.prune(1, 6);
		unpaired.sort_by_key(|(index, _)| *index);
		assert_eq!(
			unpaired,
			vec![(0, Unpaired::Missing), (1, Unpaired::Mismatch), (2, Unpaired::Missing)],
		);
		// Round 6 stays; a late vote of round 5 is not noted.
		assert_eq!(pairing.rounds.len(), 1);
		assert_eq!(
			pairing.note_classical(1, 5, 3, prevote(10), at, true, None),
			ClassicalNoted::Dropped
		);
		assert!(!pairing.rounds.contains_key(&(1, 5)));
		// A later set takes every round of the earlier one.
		assert_eq!(pairing.prune(2, 0), vec![(0, Unpaired::Missing)]);
		assert!(pairing.rounds.is_empty());
	}

	#[test]
	fn equivocations_pair_each_message() {
		let mut pairing = Pairing::<Block>::new();
		let at = Instant::now();
		pairing.note_classical(1, 5, 0, prevote(10), at, true, None);
		pairing.note_classical(1, 5, 0, prevote(11), at, true, None);
		// A third classical vote is not kept.
		assert_eq!(
			pairing.note_classical(1, 5, 0, prevote(12), at, true, None),
			ClassicalNoted::Dropped
		);
		assert_eq!(
			pairing.note_pq(1, 5, 0, prevote(11), any_signature(), at).delay,
			Some(Duration::ZERO)
		);
		assert_eq!(pairing.prune(1, 6), vec![(0, Unpaired::Mismatch)]);
	}

	#[test]
	fn holds_classical_votes_until_paired() {
		let mut pairing = Pairing::<Block>::new();
		let at = Instant::now();
		let vote = signed(prevote(10), ed25519_id(1));
		assert_eq!(
			pairing.note_classical(1, 5, 0, prevote(10), at, false, Some(vote.clone())),
			ClassicalNoted::Waiting
		);
		// The newest copy is held.
		let again = signed(prevote(10), ed25519_id(2));
		assert_eq!(
			pairing.note_classical(1, 5, 0, prevote(10), at, false, Some(again.clone())),
			ClassicalNoted::Waiting
		);
		// A post-quantum vote with another message releases nothing.
		assert!(pairing.note_pq(1, 5, 0, prevote(11), any_signature(), at).released.is_none());
		let noted = pairing.note_pq(1, 5, 0, prevote(10), any_signature(), at);
		assert_eq!(noted.released, Some(again));
		// Not counted, so no delay and no failure when the round leaves.
		assert_eq!(noted.delay, None);
		assert_eq!(
			pairing.note_classical(1, 5, 0, prevote(10), at, false, Some(vote)),
			ClassicalNoted::Paired { first: false }
		);
		pairing.note_classical(1, 5, 1, prevote(10), at, false, None);
		assert!(pairing.prune(1, 6).is_empty());
	}

	fn pq_set(n: u8, phase: PqPhase) -> PqSet {
		PqSet { authorities: (0..n).map(|i| pq_pair(i).public()).collect(), phase }
	}

	#[test]
	fn voters_follow_the_authority_list() {
		// Not the order of `VoterSet`, which sorts by id.
		let authorities = vec![(ed25519_id(3), 1), (ed25519_id(1), 1), (ed25519_id(2), 1)];
		let set = pq_set(3, PqPhase::Shadow);
		let voters = PqVoters::new(7, &authorities, Some(&set)).unwrap();
		assert_eq!(voters.set_id, 7);
		assert!(!voters.required());
		assert_eq!(voters.index_of(&ed25519_id(3)), Some(0));
		assert_eq!(voters.index_of(&ed25519_id(2)), Some(2));
		assert_eq!(voters.index_of(&ed25519_id(4)), None);
		assert_eq!(voters.key(1), Some(&pq_pair(1).public()));
		assert_eq!(voters.key(3), None);

		assert!(PqVoters::new(7, &authorities, None).is_none());
		assert!(PqVoters::new(7, &authorities, Some(&pq_set(3, PqPhase::Off))).is_none());
		assert!(PqVoters::new(7, &authorities, Some(&pq_set(2, PqPhase::Shadow))).is_none());
		let required = PqVoters::new(7, &authorities, Some(&pq_set(3, PqPhase::Required)));
		assert!(required.unwrap().required());
	}

	fn validator(set_id: SetIdNumber, round: RoundNumber) -> PqGossipValidator<Block> {
		let config = crate::Config {
			gossip_duration: Duration::from_millis(10),
			justification_generation_period: 256,
			keystore: None,
			name: None,
			local_role: Role::Authority,
			observer_enabled: true,
			telemetry: None,
			protocol_name: grandpa_protocol_name::NAME.into(),
		};
		let authorities = vec![(ed25519_id(1), 1)];
		let set_state: SharedVoterSetState<Block> = VoterSetState::live(
			0,
			&AuthoritySet::genesis(authorities.clone()).unwrap(),
			(H256::zero(), 0),
		)
		.into();
		let (classical, _) = GossipValidator::<Block>::new(config, set_state, None, None);
		classical.note_set(SetId(set_id), vec![ed25519_id(1)], |_, _| {});
		classical.note_round(Round(round), |_, _| {});
		let registry = Registry::new();
		let (validator, _) = PqGossipValidator::new(Arc::new(classical), Some(&registry));
		validator
	}

	/// Two voters, Alice and Bob, with post-quantum keys `pq_pair(0)` and `pq_pair(1)`.
	fn keyring_voters(
		set_id: SetIdNumber,
		phase: PqPhase,
	) -> (Arc<PqVoters>, Arc<VoterSet<AuthorityId>>) {
		let authorities: Vec<(AuthorityId, AuthorityWeight)> =
			[Ed25519Keyring::Alice, Ed25519Keyring::Bob]
				.iter()
				.map(|key| (key.public().into(), 1))
				.collect();
		let voters = PqVoters::new(set_id, &authorities, Some(&pq_set(2, phase))).unwrap();
		(voters, Arc::new(VoterSet::new(authorities).unwrap()))
	}

	fn vote(set_id: SetIdNumber, round: RoundNumber, index: u32, signer: u8) -> Vec<u8> {
		let message = prevote(10);
		let signature = pq_pair(signer).sign(&pq::signing_payload(round, set_id, &message));
		PqGossipMessage::<Block>::Vote(pq::PqVote { round, set_id, index, message, signature })
			.encode()
	}

	fn count(counter: &CounterVec<U64>, labels: &[&str]) -> u64 {
		counter.with_label_values(labels).get()
	}

	#[test]
	fn checks_votes_against_the_set_keys() {
		let validator = validator(4, 2);
		let who = PeerId::random();
		let (voters, voter_set) = keyring_voters(4, PqPhase::Shadow);
		validator.note_round(4, 2, Some(voters.clone()), voter_set.clone());

		let topic = round_topic::<Block>(2, 4);
		assert_eq!(validator.check(&who, &vote(4, 2, 1, 1)), Ok(Checked::Vote(topic)));
		assert_eq!(validator.check(&who, &vote(4, 2, 1, 0)), Err(Some(cost::BAD_SIGNATURE)));
		assert_eq!(validator.check(&who, &vote(4, 2, 2, 1)), Err(Some(cost::UNKNOWN_VOTER)));
		assert_eq!(
			validator.check(&who, &vote(4, 5, 1, 1)),
			Err(Some(Misbehavior::FutureMessage.cost()))
		);
		assert_eq!(validator.check(&who, &vote(3, 2, 1, 1)), Err(Some(cost::PAST_REJECTION)));
		assert!(matches!(validator.check(&who, &[9, 9, 9]), Err(Some(_))));

		let metrics = validator.metrics.as_ref().unwrap();
		assert_eq!(count(&metrics.votes, &["valid"]), 1);
		assert_eq!(count(&metrics.votes, &["invalid"]), 1);
		assert_eq!(count(&metrics.votes, &["unknown_voter"]), 1);
		assert_eq!(count(&metrics.failures, &["1", "invalid"]), 1);

		// Bob's classical vote pairs with his post-quantum vote; Alice sent none. Both pass.
		let alice = signed(prevote(10), Ed25519Keyring::Alice.public().into());
		let bob = signed(prevote(10), Ed25519Keyring::Bob.public().into());
		assert!(validator.note_classical(&voters, 2, &alice, true));
		assert!(validator.note_classical(&voters, 2, &bob, true));
		assert_eq!(count(&metrics.pairs, &["paired"]), 1);
		validator.note_round(4, 2 + PAIRING_ROUNDS + 1, Some(voters), voter_set);
		assert_eq!(count(&metrics.pairs, &["missing"]), 1);
		assert_eq!(count(&metrics.failures, &["0", "missing"]), 1);
	}

	#[test]
	fn discards_votes_of_a_set_in_phase_off() {
		let validator = validator(4, 2);
		let (_, voter_set) = keyring_voters(4, PqPhase::Shadow);
		validator.note_round(4, 2, None, voter_set);
		assert_eq!(validator.check(&PeerId::random(), &vote(4, 2, 0, 0)), Err(None));
		let metrics = validator.metrics.as_ref().unwrap();
		assert_eq!(count(&metrics.votes, &["valid"]), 0);
	}

	#[test]
	fn required_set_releases_votes_once_paired() {
		let validator = validator(4, 2);
		let (voters, voter_set) = keyring_voters(4, PqPhase::Required);
		validator.note_round(4, 2, Some(voters.clone()), voter_set);
		let (tx, mut released) = tracing_unbounded("test", 10);
		validator.rounds.lock().insert((4, 2), tx);

		let bob = signed(prevote(10), Ed25519Keyring::Bob.public().into());
		assert!(!validator.note_classical(&voters, 2, &bob, true));
		assert!(released.try_recv().is_err());
		assert!(validator.check(&PeerId::random(), &vote(4, 2, 1, 1)).is_ok());
		assert_eq!(released.try_recv().unwrap(), bob.clone());
		// Once paired, a vote passes at once.
		assert!(validator.note_classical(&voters, 2, &bob, true));

		// A post-quantum vote first: the classical vote passes when it comes.
		assert!(validator.check(&PeerId::random(), &vote(4, 2, 0, 0)).is_ok());
		let alice = signed(prevote(10), Ed25519Keyring::Alice.public().into());
		assert!(validator.note_classical(&voters, 2, &alice, true));
		assert!(released.try_recv().is_err());
	}

	fn signed_precommit(
		key: Ed25519Keyring,
		round: RoundNumber,
		set_id: SetIdNumber,
		number: u64,
	) -> finality_grandpa::SignedPrecommit<
		H256,
		u64,
		sp_consensus_grandpa::AuthoritySignature,
		AuthorityId,
	> {
		let precommit = finality_grandpa::Precommit {
			target_hash: H256::repeat_byte(number as u8),
			target_number: number,
		};
		let message = finality_grandpa::Message::Precommit(precommit.clone());
		let payload = sp_consensus_grandpa::localized_payload(round, set_id, &message);
		finality_grandpa::SignedPrecommit {
			precommit,
			signature: key.sign(&payload).into(),
			id: key.public().into(),
		}
	}

	fn pq_signature(
		signer: u8,
		round: RoundNumber,
		set_id: SetIdNumber,
		message: &TestMessage,
	) -> pq::AuthoritySignature {
		pq_pair(signer).sign(&pq::signing_payload(round, set_id, message))
	}

	/// A commit of Alice's and Bob's precommits for block 10, each post-quantum signature by
	/// `signers`.
	fn commit(round: RoundNumber, set_id: SetIdNumber, signers: [u8; 2]) -> PqFullCommit<Block> {
		let precommits: Vec<_> = [Ed25519Keyring::Alice, Ed25519Keyring::Bob]
			.iter()
			.map(|key| signed_precommit(*key, round, set_id, 10))
			.collect();
		let signatures = precommits
			.iter()
			.zip(signers)
			.map(|(signed, signer)| {
				let message = finality_grandpa::Message::Precommit(signed.precommit.clone());
				pq_signature(signer, round, set_id, &message)
			})
			.collect();
		let commit = CompactCommit::<<Block as BlockT>::Header> {
			target_hash: H256::repeat_byte(10),
			target_number: 10,
			precommits: precommits.iter().map(|signed| signed.precommit.clone()).collect(),
			auth_data: precommits
				.iter()
				.map(|signed| (signed.signature.clone(), signed.id.clone()))
				.collect(),
		};
		PqFullCommit { round: Round(round), set_id: SetId(set_id), commit, signatures }
	}

	#[test]
	fn checks_commits_and_passes_them_on_under_phase_required() {
		let validator = validator(4, 2);
		let who = PeerId::random();
		let (voters, voter_set) = keyring_voters(4, PqPhase::Required);
		validator.note_round(4, 2, Some(voters.clone()), voter_set);
		let (tx, mut global) = tracing_unbounded("test", 10);
		*validator.global.lock() = Some((4, tx));

		let bad = PqGossipMessage::Commit(commit(2, 4, [0, 0])).encode();
		assert!(matches!(validator.check(&who, &bad), Err(Some(_))));
		let mut short = commit(2, 4, [0, 1]);
		short.signatures.pop();
		assert_eq!(
			validator.check(&who, &PqGossipMessage::Commit(short).encode()),
			Err(Some(cost::MALFORMED_COMMIT))
		);
		assert!(global.try_recv().is_err());

		let good = PqGossipMessage::Commit(commit(2, 4, [0, 1])).encode();
		assert_eq!(validator.check(&who, &good), Ok(Checked::Commit(global_topic::<Block>(4))));
		assert!(matches!(
			global.try_recv(),
			Ok(PqGlobal::Commit { round: Round(2), set_id: SetId(4), .. })
		));
		// Its signatures are in the pairing, for the justification.
		assert!(validator.pairing.lock().signature(4, 2, 1, &precommit(10)).is_some());
		let metrics = validator.metrics.as_ref().unwrap();
		assert_eq!(count(&metrics.global, &["commit", "valid"]), 1);
		assert_eq!(count(&metrics.global, &["commit", "invalid"]), 1);
		// The prefix the gossip filters read.
		let (variant, prefix) = peek::<Block>(&good).unwrap();
		assert_eq!(variant, 1);
		let prefix = prefix.unwrap();
		assert_eq!((prefix.set_id, prefix.target_number), (SetId(4), 10));
	}

	#[test]
	fn discards_unrequested_catch_ups() {
		let validator = validator(4, 2);
		let (voters, voter_set) = keyring_voters(4, PqPhase::Required);
		validator.note_round(4, 2, Some(voters), voter_set);
		let catch_up = PqFullCatchUp::<Block> {
			set_id: SetId(4),
			catch_up: finality_grandpa::CatchUp {
				round_number: 7,
				prevotes: Vec::new(),
				precommits: Vec::new(),
				base_hash: H256::zero(),
				base_number: 0,
			},
			prevote_signatures: Vec::new(),
			precommit_signatures: Vec::new(),
		};
		assert_eq!(
			validator.check(&PeerId::random(), &PqGossipMessage::CatchUp(catch_up).encode()),
			Err(Some(Misbehavior::OutOfScopeMessage.cost()))
		);
	}

	#[test]
	fn catch_up_replies_carry_the_completed_round_signatures() {
		let validator = validator(4, 2);
		let (voters, voter_set) = keyring_voters(4, PqPhase::Required);
		validator.note_round(4, 2, Some(voters.clone()), voter_set);
		let alice = signed_precommit(Ed25519Keyring::Alice, 1, 4, 10);
		let message = finality_grandpa::Message::Precommit(alice.precommit.clone());
		let signature = pq_signature(0, 1, 4, &message);
		let votes = vec![signed(message.clone(), alice.id.clone())];
		// Not in the pairing: no signature, nothing to persist.
		assert_eq!(validator.note_completed(&voters, 1, &votes).map(|v| v.len() > 0), Some(true));
		assert!(validator.completed.lock().as_ref().unwrap().votes.is_empty());
		validator.note_pq(4, 1, 0, message.clone(), signature.clone());
		validator.note_completed(&voters, 1, &votes).unwrap();
		// The pairing loses the round; the completed round keeps it.
		validator.note_round(
			4,
			1 + PAIRING_ROUNDS + 1,
			Some(voters.clone()),
			keyring_voters(4, PqPhase::Required).1,
		);
		let reply = CatchUpReply {
			who: PeerId::random(),
			set_id: SetId(4),
			catch_up: finality_grandpa::CatchUp {
				round_number: 1,
				prevotes: Vec::new(),
				precommits: vec![alice],
				base_hash: H256::zero(),
				base_number: 0,
			},
		};
		let encoded = validator.catch_up_message(&reply).unwrap();
		let PqGossipMessage::CatchUp(full) =
			PqGossipMessage::<Block>::decode_all(&mut &encoded[..]).unwrap()
		else {
			panic!("a catch-up")
		};
		assert_eq!(full.precommit_signatures, vec![signature]);
		// A set in phase `Shadow` sends none.
		let (shadow, voter_set) = keyring_voters(4, PqPhase::Shadow);
		validator.note_set(4, Some(shadow), voter_set);
		assert!(validator.catch_up_message(&reply).is_none());
	}

	#[test]
	fn equivocation_reports_carry_both_post_quantum_signatures() {
		let validator = validator(4, 2);
		let (voters, voter_set) = keyring_voters(4, PqPhase::Required);
		validator.note_round(4, 2, Some(voters.clone()), voter_set);
		let alice = Ed25519Keyring::Alice;
		let id: AuthorityId = alice.public().into();
		let (first, second) = (prevote(10), prevote(11));
		validator.note_pq(4, 2, 0, first.clone(), pq_signature(0, 2, 4, &first));
		assert!(validator
			.equivocation_signatures(&voters, 2, &id, first.clone(), second.clone())
			.is_none());
		validator.note_pq(4, 2, 0, second.clone(), pq_signature(0, 2, 4, &second));
		let (first_signature, second_signature) = validator
			.equivocation_signatures(&voters, 2, &id, first.clone(), second.clone())
			.unwrap();
		let vote = |message: &TestMessage| {
			let finality_grandpa::Message::Prevote(prevote) = message else { unreachable!() };
			let payload = sp_consensus_grandpa::localized_payload(2, 4, message);
			(prevote.clone(), alice.sign(&payload).into())
		};
		let equivocation =
			sp_consensus_grandpa::Equivocation::Prevote(finality_grandpa::Equivocation {
				round_number: 2,
				identity: id,
				first: vote(&first),
				second: vote(&second),
			});
		let mut proof =
			pq::PqEquivocationProof { set_id: 4, equivocation, first_signature, second_signature };
		assert!(pq::check_pq_equivocation_proof(&proof, &pq_pair(0).public()));
		assert!(!pq::check_pq_equivocation_proof(&proof, &pq_pair(1).public()));
		std::mem::swap(&mut proof.first_signature, &mut proof.second_signature);
		assert!(!pq::check_pq_equivocation_proof(&proof, &pq_pair(0).public()));
	}

	#[test]
	fn checks_justification_signatures() {
		let (voters, _) = keyring_voters(4, PqPhase::Required);
		let full = commit(2, 4, [0, 1]);
		let precommits = full
			.commit
			.precommits
			.iter()
			.zip(&full.commit.auth_data)
			.map(|(precommit, (signature, id))| finality_grandpa::SignedPrecommit {
				precommit: precommit.clone(),
				signature: signature.clone(),
				id: id.clone(),
			})
			.collect();
		let justification =
			GrandpaJustification::<Block>::from(sp_consensus_grandpa::GrandpaJustification {
				round: 2,
				commit: finality_grandpa::Commit {
					target_hash: H256::repeat_byte(10),
					target_number: 10,
					precommits,
				},
				votes_ancestries: Vec::new(),
			});
		let mut pq_justification = pq::PqJustification { signatures: full.signatures };
		assert!(verify_justification(&voters, &justification, &pq_justification));
		pq_justification.signatures.swap(0, 1);
		assert!(!verify_justification(&voters, &justification, &pq_justification));
		pq_justification.signatures.pop();
		assert!(!verify_justification(&voters, &justification, &pq_justification));
	}

	#[test]
	fn largest_catch_up_fits_the_notification_limit() {
		// 256 voters, each with two prevotes and two precommits.
		let pq_signature = any_signature();
		let signature = sp_consensus_grandpa::AuthoritySignature::unchecked_from([0; 64]);
		let mut prevotes = Vec::new();
		let mut precommits = Vec::new();
		for i in 0..256u32 {
			let mut id = [0u8; 32];
			id[..4].copy_from_slice(&i.to_le_bytes());
			let id = AuthorityId::unchecked_from(id);
			for number in [10u64, 11] {
				let target_hash = H256::repeat_byte(number as u8);
				prevotes.push(finality_grandpa::SignedPrevote {
					prevote: finality_grandpa::Prevote { target_hash, target_number: number },
					signature: signature.clone(),
					id: id.clone(),
				});
				precommits.push(finality_grandpa::SignedPrecommit {
					precommit: finality_grandpa::Precommit { target_hash, target_number: number },
					signature: signature.clone(),
					id: id.clone(),
				});
			}
		}
		let full = PqFullCatchUp::<Block> {
			set_id: SetId(u64::MAX),
			prevote_signatures: vec![pq_signature.clone(); prevotes.len()],
			precommit_signatures: vec![pq_signature; precommits.len()],
			catch_up: finality_grandpa::CatchUp {
				round_number: u64::MAX,
				prevotes,
				precommits,
				base_hash: H256::zero(),
				base_number: u64::MAX,
			},
		};
		let size = PqGossipMessage::CatchUp(full).encoded_size() as u64;
		assert!(size <= MAX_NOTIFICATION_SIZE, "{size} > {MAX_NOTIFICATION_SIZE}");
	}
}
