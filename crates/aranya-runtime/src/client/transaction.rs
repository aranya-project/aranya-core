use alloc::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    vec::Vec,
};
use core::{marker::PhantomData, mem};

use buggy::{BugExt as _, bug};
use tracing::{error, instrument, warn};

use super::braiding;
use crate::{
    Address, BraidBuffer, ClientError, CmdId, Command, CommandExt as _, GraphId, InvalidMerge,
    Location, MAX_COMMAND_LENGTH, MergeIds, Perspective as _, Policy, PolicyError, PolicyId,
    PolicyStore, Prior, Priority, Revertable as _, RuntimeBuffers, Segment as _, Sink, Storage,
    StorageError, StorageProvider, TraversalBuffer,
    policy::{CommandPlacement, NullSink},
    storage::{HeadSet, HeadSetOffset, LocatedAddress, Spill},
    sync::{PeerCache, SessionHeads},
};

/// Transaction used to receive many commands at once.
///
/// The transaction allows us to have many temporary heads at once, so we don't
/// need as many merges when adding commands. When the transaction is committed,
/// we will merge all temporary heads and the graph head, and then commit the
/// result as the new graph head.
pub struct Transaction<SP: StorageProvider, PS> {
    /// The ID of the associated graph
    graph_id: GraphId,
    /// Stamp of the committed head set when this transaction first read it,
    /// used to detect intervening commits.
    original_heads_offset: Option<HeadSetOffset>,
    /// Current working perspective
    perspective: Option<SP::Perspective>,
    /// Written but not committed heads
    heads: BTreeMap<CmdId, Location>,
    /// Tag for associated policy store
    policy_store: PhantomData<PS>,
}

impl<SP: StorageProvider, PS> Transaction<SP, PS> {
    pub(super) const fn new(graph_id: GraphId) -> Self {
        Self {
            graph_id,
            original_heads_offset: None,
            perspective: None,
            heads: BTreeMap::new(),
            policy_store: PhantomData,
        }
    }
}

impl<SP: StorageProvider, PS: PolicyStore> Transaction<SP, PS> {
    /// Returns the transaction's graph id.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Find a given id if reachable within this transaction.
    ///
    /// Searches the committed heads and the transaction's written heads, including those beneath
    /// the current perspective. Does not search the current perspective, which should be written
    /// out beforehand or searched with [`Perspective::includes`].
    ///
    /// [`Perspective::includes`]: crate::Perspective::includes
    fn locate(
        &self,
        storage: &mut SP::Storage,
        address: Address,
        buffer: &mut TraversalBuffer,
    ) -> Result<Option<Location>, ClientError> {
        // Search from committed head.
        if let Some(found) = storage.get_location(address, buffer)? {
            return Ok(Some(found));
        }
        // Search from our temporary heads.
        for &head in self.heads.values() {
            if let Some(found) = storage.get_location_from(head, address, buffer)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Write any in-flight perspective into a segment so all accumulated commands
    /// are persisted and reflected in `self.heads`. Does NOT commit or braid.
    ///
    /// `commit` flushes automatically; callers only need this to make
    /// [`Self::session_heads`] reflect every accumulated command before
    /// committing (e.g. to advertise the frontier while syncing).
    pub fn flush(&mut self, storage: &mut SP::Storage) -> Result<(), ClientError> {
        if let Some(p) = Option::take(&mut self.perspective) {
            let segment = storage.write(p)?;
            for p in segment.prior_addresses() {
                self.heads.remove(&p.id);
            }
            self.heads
                .insert(segment.head_id(), segment.head_location()?);
        }
        Ok(())
    }

    /// The frontier to advertise to a sync peer: the durable cache plus this
    /// transaction's accumulated (received-but-uncommitted) tips. Call `flush`
    /// first so every accumulated command is in a written segment with a real
    /// location.
    pub fn session_heads<'a>(&'a self, cache: &'a PeerCache) -> SessionHeads<'a> {
        SessionHeads {
            cache,
            session: Some(&self.heads),
        }
    }

    /// Write current perspective, merge transaction heads, and commit to graph.
    pub(super) fn commit<F, MS>(
        mut self,
        provider: &mut SP,
        policy_store: &mut PS,
        sink: &mut impl Sink<PS::Effect>,
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: &MS,
    ) -> Result<bool, ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let storage = provider.get_storage(self.graph_id)?;

        let Some(original_heads_offset) = self.original_heads_offset.take() else {
            return Ok(false);
        };
        if original_heads_offset != storage.heads_offset()? {
            return Err(ClientError::ConcurrentTransaction);
        }

        // Persist any in-flight perspective into self.heads.
        self.flush(storage)?;

        if self.heads.is_empty() {
            return Ok(false);
        }

        // The committed head set is the live tips, sorted by id as `HeadSet`
        // stores them.
        let heads: Vec<LocatedAddress> = self
            .heads
            .iter()
            .map(|(id, loc)| LocatedAddress {
                id: *id,
                segment: loc.segment,
                max_cut: loc.max_cut,
            })
            .collect();

        // Rebuild the fact cache for this head set. A multi-head braid also
        // yields the heads' LCA, which the head set keeps.
        let (head_set, fact_cache) = if let [head] = heads[..] {
            // Single head: reuse that head's fact index.
            let facts = storage.get_segment(head.location())?.facts()?;
            (HeadSet::single(head), facts)
        } else {
            // Multi-head: braid the heads into a merged fact index.
            // TODO(multi-policy): if heads can have differing policies, fold choose_policy
            // over the head set instead of taking head 0's policy.
            let head_locs: Vec<Location> = heads.iter().map(|h| h.location()).collect();
            let policy_id = storage.get_segment(head_locs[0])?.policy();
            let policy = policy_store.get_policy(policy_id)?;
            let (facts, lca) = evaluate_braid::<_, PS, F, MS>(
                storage,
                &head_locs,
                sink,
                &policy,
                &mut buffers.traversal.primary,
                &mut buffers.braid,
                make_spill,
            )?;
            (HeadSet::new(heads, lca), facts)
        };

        storage.commit_heads(head_set, fact_cache)?;
        Ok(true)
    }

    /// Attempt to store the `command` in the graph with `graph_id`. Effects will be
    /// emitted to the `sink`. This interface is used when syncing with another device
    /// and integrating the new commands.
    #[instrument(skip_all, fields(graph = %self.graph_id, commands = commands.len()))]
    pub(super) fn add_commands<F, MS>(
        &mut self,
        commands: &[impl Command],
        provider: &mut SP,
        policy_store: &mut PS,
        sink: &mut impl Sink<PS::Effect>,
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: &MS,
    ) -> Result<usize, ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let mut commands = commands.iter();
        let mut count: usize = 0;

        // Get storage or try to initialize with first command.
        let storage = match provider.get_storage(self.graph_id) {
            Ok(s) => s,
            Err(StorageError::NoSuchStorage) => {
                let Some(command) = commands.next() else {
                    warn!("no commands received for empty graph");
                    return Ok(count);
                };
                count = count.checked_add(1).assume("must not overflow")?;
                self.init(command, policy_store, provider, sink)?
            }
            Err(e) => return Err(e.into()),
        };

        if self.original_heads_offset.is_none() {
            for la in storage.get_heads()?.iter() {
                self.heads.insert(la.id, la.location());
            }
            self.original_heads_offset = Some(storage.heads_offset()?);
        }

        // Handle remaining commands.
        for command in commands {
            if self
                .perspective
                .as_ref()
                .is_some_and(|p| p.includes(command.id()))
            {
                // Command in current perspective.
                continue;
            }

            if self
                .locate(storage, command.address()?, &mut buffers.traversal.primary)?
                .is_some()
            {
                // Command already added.
                continue;
            }
            match command.parent() {
                Prior::None => {
                    if command.id().as_base() == self.graph_id.as_base() {
                        // Graph already initialized, extra init just spurious
                    } else {
                        // A synced command claiming to be an init for a
                        // different graph is invalid peer input.
                        error!(
                            command.id = %command.id(),
                            "init command ID does not match graph ID"
                        );
                        return Err(ClientError::InitError);
                    }
                }
                Prior::Single(parent) => {
                    self.add_single(
                        storage,
                        policy_store,
                        sink,
                        command,
                        parent,
                        &mut buffers.traversal.primary,
                    )?;
                    count = count.checked_add(1).assume("must not overflow")?;
                }
                Prior::Merge(left, right) => {
                    self.add_merge::<F, MS>(
                        storage,
                        policy_store,
                        sink,
                        command,
                        (left, right),
                        buffers,
                        make_spill,
                    )?;
                    count = count.checked_add(1).assume("must not overflow")?;
                }
            }
        }

        Ok(count)
    }

    fn add_single(
        &mut self,
        storage: &mut <SP as StorageProvider>::Storage,
        policy_store: &mut PS,
        sink: &mut impl Sink<PS::Effect>,
        command: &impl Command,
        parent: Address,
        buffer: &mut TraversalBuffer,
    ) -> Result<(), ClientError> {
        let perspective = self.get_perspective(parent, storage, buffer)?;

        let policy_id = perspective.policy();
        let policy = policy_store.get_policy(policy_id)?;

        // Try to run command, or revert if failed.
        sink.begin();
        let checkpoint = perspective.checkpoint();
        let result = policy
            .call_rule(
                command,
                perspective,
                sink,
                CommandPlacement::OnGraphAtOrigin,
            )
            .map_err(ClientError::from)
            .and_then(|priority| Ok(perspective.add_command(command, priority)?));
        if let Err(e) = result {
            sink.rollback();
            perspective.revert(checkpoint)?;
            return Err(e);
        }
        sink.commit();

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_merge<F, MS>(
        &mut self,
        storage: &mut <SP as StorageProvider>::Storage,
        policy_store: &mut PS,
        sink: &mut impl Sink<PS::Effect>,
        command: &impl Command,
        (left, right): (Address, Address),
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: &MS,
    ) -> Result<bool, ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        validate_merge::<PS::Policy>(command)?;

        // Must always start a new perspective for merges.
        self.flush(storage)?;

        let left_loc = self
            .locate(storage, left, &mut buffers.traversal.primary)?
            .ok_or(ClientError::NoSuchParent(left.id))?;
        let right_loc = self
            .locate(storage, right, &mut buffers.traversal.primary)?
            .ok_or(ClientError::NoSuchParent(right.id))?;

        // The parents of a merge must be concurrent. If one were an ancestor of the
        // other (or they were the same command), the braid would replay the ancestor's
        // commands on top of facts that already include them.
        if left_loc == right_loc
            || storage.is_ancestor(left_loc, right_loc, &mut buffers.traversal.primary)?
            || storage.is_ancestor(right_loc, left_loc, &mut buffers.traversal.primary)?
        {
            return Err(InvalidMerge::SequentialParents.into());
        }

        let (policy, policy_id) = choose_policy(storage, policy_store, left_loc, right_loc)?;

        // Braid commands from left and right into an ordered sequence.
        let (braid, last_common_ancestor) = evaluate_braid::<_, PS, F, MS>(
            storage,
            &[left_loc, right_loc],
            sink,
            &policy,
            &mut buffers.traversal.primary,
            &mut buffers.braid,
            make_spill,
        )?;

        let mut perspective = storage.new_merge_perspective(
            left_loc,
            right_loc,
            last_common_ancestor,
            policy_id,
            braid,
        )?;
        // A merge's priority is fully determined by its structure.
        perspective.add_command(command, Priority::Merge)?;

        self.perspective = Some(perspective);

        Ok(true)
    }

    /// Get a perspective to which we can add a command with the given parant.
    ///
    /// If parent is the head of the current perspective, we can just use it.
    /// Otherwise, we must write out the perspective and get a new one.
    fn get_perspective(
        &mut self,
        parent: Address,
        storage: &mut <SP as StorageProvider>::Storage,
        buffer: &mut TraversalBuffer,
    ) -> Result<&mut <SP as StorageProvider>::Perspective, ClientError> {
        let phead = match &self.perspective {
            Some(p) => match p.head_address()? {
                Prior::None | Prior::Merge(_, _) => bug!("expected single head"),
                Prior::Single(addr) => Some(addr),
            },
            None => None,
        };
        // Compare the whole address: the max cut is claimed by the peer, and
        // `add_command` only accepts an exact match.
        if phead == Some(parent) {
            // Command will append to current perspective.
            return Ok(self
                .perspective
                .as_mut()
                .assume("trx has perspective when has phead")?);
        }

        // Write out the current perspective.
        self.flush(storage)?;

        let loc = self
            .locate(storage, parent, buffer)?
            .ok_or(ClientError::NoSuchParent(parent.id))?;

        // Get a new perspective and store it in the transaction.
        let p = self
            .perspective
            .insert(storage.get_linear_perspective(loc)?);

        Ok(p)
    }

    fn init<'sp>(
        &mut self,
        command: &impl Command,
        policy_store: &mut PS,
        provider: &'sp mut SP,
        sink: &mut impl Sink<PS::Effect>,
    ) -> Result<&'sp mut <SP as StorageProvider>::Storage, ClientError> {
        // Graph ID is the id of the init command by definition.
        if self.graph_id.as_base() != command.id().as_base() {
            error!(
                command.id = %command.id(),
                "init command ID does not match graph ID"
            );
            return Err(ClientError::InitError);
        }

        // The init command must not have a parent.
        if !matches!(command.parent(), Prior::None) {
            error!(
                parent = ?command.parent(),
                "init command has parent(s)"
            );
            return Err(ClientError::InitError);
        }

        // The graph must have policy to start with.
        let Some(policy_data) = command.policy() else {
            error!("init command has no policy");
            return Err(ClientError::InitError);
        };

        let policy_id = policy_store.add_policy(policy_data)?;
        let policy = policy_store.get_policy(policy_id)?;

        // Get an empty perspective and run the init command.
        let mut perspective = provider.new_perspective(policy_id);
        sink.begin();
        if let Err(e) = policy.call_rule(
            command,
            &mut perspective,
            sink,
            CommandPlacement::OnGraphAtOrigin,
        ) {
            sink.rollback();
            // We don't need to revert perspective since we just drop it.
            return Err(e.into());
        }
        // An init's priority is fully determined by its structure.
        if let Err(e) = perspective.add_command(command, Priority::Init) {
            sink.rollback();
            return Err(e.into());
        }

        let (_, storage) = provider.new_storage(perspective)?;

        // Wait to commit until we are absolutely sure we've initialized.
        sink.commit();

        Ok(storage)
    }
}

/// Validate that a merge command has ordered parents and the correct ID.
fn validate_merge<P: Policy>(command: &impl Command) -> Result<(), ClientError> {
    #[cfg(feature = "testing")]
    if P::BYPASS_MERGE_VALIDATION_FOR_TESTING {
        return Ok(());
    }

    // Assume we are called with a merge command.
    let Prior::Merge(left, right) = command.parent() else {
        bug!("validating a merge command")
    };

    // Ensure parents are ordered.
    let merge_ids = MergeIds::from_ordered(left, right)?;

    // Ensure ID is correct.
    let expected_merge_id = P::merge(&mut [0u8; MAX_COMMAND_LENGTH], merge_ids)?.id();
    if command.id() != expected_merge_id {
        return Err(InvalidMerge::BadId.into());
    }

    Ok(())
}

/// Braid `heads` together and fold every braided command into a fact index
/// (the merged perspective). Emits effects to `sink`. Returns the fact index
/// and the N-way LCA.
#[allow(clippy::too_many_arguments)]
fn evaluate_braid<S, PS, F, MS>(
    storage: &mut S,
    heads: &[Location],
    sink: &mut impl Sink<PS::Effect>,
    policy: &PS::Policy,
    traversal: &mut TraversalBuffer,
    braid_buf: &mut BraidBuffer<S::Segment>,
    make_spill: &MS,
) -> Result<(S::FactIndex, Location), ClientError>
where
    S: Storage,
    PS: PolicyStore,
    F: Spill,
    MS: Fn() -> Result<F, StorageError>,
{
    let last_common_ancestor = braiding::last_common_ancestor(storage, heads)?;
    let mut order = braiding::braid::<_, F, MS>(
        storage,
        heads,
        last_common_ancestor,
        traversal,
        braid_buf,
        make_spill,
    )?;

    let mut iter = order.iter()?;
    let first = iter.next().assume("braid is non-empty")??;

    let mut braid_perspective = storage.get_fact_perspective(first)?;

    sink.begin();

    // TODO: LRU and no-alloc.
    // Note that this will be at most the graph width and we already
    // hold that many segments in memory during `braiding::braid`.
    let mut segment_cache = BTreeMap::new();

    while let Some(location) = iter.next().transpose()? {
        // Get the segment from the cache or load it. If `location` is the head of the segment, we
        // won't need it afterward so we remove it from the cache if present and just hold it in
        // `temporary_segment` to be used this one time.
        let temporary_segment;
        let segment = match segment_cache.entry(location.segment) {
            Entry::Vacant(e) => {
                let segment = storage.get_segment(location)?;
                if location.max_cut == segment.longest_max_cut()? {
                    temporary_segment = segment;
                    &temporary_segment
                } else {
                    e.insert(segment)
                }
            }
            Entry::Occupied(e) => {
                if location.max_cut == e.get().longest_max_cut()? {
                    temporary_segment = e.remove();
                    &temporary_segment
                } else {
                    e.into_mut()
                }
            }
        };

        let command = segment
            .get_command(location)
            .assume("braid only contains existing commands")?;

        let result = policy.call_rule(
            &command,
            &mut braid_perspective,
            sink,
            CommandPlacement::OnGraphInBraid,
        );

        // If the command failed in an uncontrolled way, rollback
        if let Err(e) = result
            && !matches!(e, PolicyError::Rejected)
        {
            sink.rollback();
            return Err(e.into());
        }
    }

    let braid = storage.write_facts(braid_perspective)?;

    sink.commit();

    Ok((braid, last_common_ancestor))
}

/// Pairwise-merge a head set down to a single head, writing merge segments.
/// Returns the resulting single head location. A one-element set is returned
/// as-is (no merge).
/// Deterministic pairwise fold over a head set: pop two entries off the
/// front, combine them, push the result on the back, until one remains.
///
/// Both [`collapse_heads`] and [`synthetic_head`] fold through this function
/// so they always pair heads identically — that shared pairing is what makes
/// the virtual head computed by one peer equal the merge another peer
/// materializes from the same head set.
fn fold_merge_pairs<E>(
    entries: impl IntoIterator<Item = E>,
    mut step: impl FnMut(E, E) -> Result<E, ClientError>,
) -> Result<E, ClientError> {
    let mut q: VecDeque<E> = entries.into_iter().collect();
    while let Some(left) = q.pop_front() {
        let Some(right) = q.pop_front() else {
            return Ok(left);
        };
        q.push_back(step(left, right)?);
    }
    bug!("head set was empty");
}

pub(crate) fn collapse_heads<S, PS, F, MS>(
    storage: &mut S,
    policy_store: &mut PS,
    heads: HeadSet,
    buffers: &mut RuntimeBuffers<S::Segment>,
    make_spill: &MS,
) -> Result<Location, ClientError>
where
    S: Storage,
    PS: PolicyStore,
    F: Spill,
    MS: Fn() -> Result<F, StorageError>,
{
    // The multi-head state being collapsed was produced by a `commit` that
    // already braided these same heads and emitted their effects in converged
    // order. Re-braiding the identical head set yields no new effects (braid
    // order is a stable global sort by `(priority, id)`), so emitting again
    // would only duplicate what `commit` delivered.
    let mut null = NullSink;
    let merged = fold_merge_pairs(heads.iter(), |mut left, mut right| {
        let (policy, policy_id) =
            choose_policy(storage, policy_store, left.location(), right.location())?;

        let mut buf = [0u8; MAX_COMMAND_LENGTH];
        let merge_ids =
            MergeIds::new(left.address(), right.address()).assume("merging different ids")?;
        if left.id > right.id {
            mem::swap(&mut left, &mut right);
        }
        let command = PS::Policy::merge(&mut buf, merge_ids)?;

        let (braid, last_common_ancestor) = evaluate_braid::<_, PS, F, MS>(
            storage,
            &[left.location(), right.location()],
            &mut null,
            &policy,
            &mut buffers.traversal.primary,
            &mut buffers.braid,
            make_spill,
        )?;

        let mut perspective = storage.new_merge_perspective(
            left.location(),
            right.location(),
            last_common_ancestor,
            policy_id,
            braid,
        )?;
        perspective.add_command(&command, Priority::Merge)?;
        let segment = storage.write(perspective)?;
        let loc = segment.head_location()?;
        Ok(LocatedAddress {
            id: segment.head_id(),
            segment: loc.segment,
            max_cut: loc.max_cut,
        })
    })?;
    Ok(merged.location())
}

/// Computes the address a graph advertises to signal its state to peers
/// (e.g. in a sync hello notification).
///
/// A single-head graph advertises its head. A multi-head graph advertises
/// the merge its head set would collapse to, built with the same pairwise
/// fold as [`collapse_heads`] but never written to storage. Merges are
/// deterministic, so a peer holding the same head set computes the same
/// address, and a peer that already collapsed these heads (by writing a
/// command on top) has this exact command committed in its graph.
pub(crate) fn synthetic_head<P>(heads: &HeadSet) -> Result<Address, ClientError>
where
    P: Policy,
{
    if heads.len() == 1 {
        let only = heads.iter().next().assume("head set has one head")?;
        return Ok(only.address());
    }

    let entries = heads.iter().map(LocatedAddress::address);

    fold_merge_pairs(entries, |left, right| {
        let merge_ids = MergeIds::new(left, right).assume("merging different ids")?;
        let mut buf = [0u8; MAX_COMMAND_LENGTH];
        let command = P::merge(&mut buf, merge_ids)?;
        Ok(command.address()?)
    })
}

/// Select the policy from two locations with the greatest serial value.
fn choose_policy<PS: PolicyStore>(
    storage: &impl Storage,
    policy_store: &mut PS,
    left: Location,
    right: Location,
) -> Result<(PS::Policy, PolicyId), ClientError> {
    let left = get_policy(storage, policy_store, left)?;
    let right = get_policy(storage, policy_store, right)?;
    if left.1 != right.1 {
        bug!("merging different policies, should be unreachable?");
    }
    Ok(left)
}

fn get_policy<PS: PolicyStore>(
    storage: &impl Storage,
    policy_store: &mut PS,
    location: Location,
) -> Result<(PS::Policy, PolicyId), ClientError> {
    let segment = storage.get_segment(location)?;
    let policy_id = segment.policy();
    let policy = policy_store.get_policy(policy_id)?;
    Ok((policy, policy_id))
}

#[cfg(test)]
mod test {
    use std::{assert_matches, cell::Cell, collections::HashMap};

    use aranya_crypto::id::{Id, IdTag};
    use test_log::test;

    use super::*;
    use crate::{
        Bytes, ClientState, FlavorCtx, Keys, MaxCut, MemSpill, MergeIds, NullSink, Perspective,
        Policy, Prioritized as _, Priority, TraversalBuffer, mem_spill,
        policy::{CommandPlacement, PolicyStoreError},
        storage::linear::testing::MemStorageProvider,
        testing::{hash_for_testing_only, short_b58},
    };

    struct SeqPolicyStore;

    /// [`SeqPolicy`] is a very simple policy which appends the id of each
    /// command to a fact named `b"seq"`. At each point in the graph, the value
    /// of this fact should be equal to the ids in braid order of all facts up
    /// to that point.
    struct SeqPolicy;

    /// Name prefix marking finalize commands, mirroring the "q" quiet
    /// convention: [`SeqPolicy`] derives priorities from the command data
    /// (its name), so finalize-ness must be spelled in the name. A plain
    /// "f" stays a basic command.
    const FINALIZE_PREFIX: &[u8] = b"fff";

    struct SeqCommand {
        id: CmdId,
        prior: Prior<Address>,
        data: Box<str>,
    }

    enum Never {}

    impl PolicyStore for SeqPolicyStore {
        type Policy = SeqPolicy;
        type Effect = Never;

        fn add_policy(&mut self, _policy: &[u8]) -> Result<PolicyId, PolicyStoreError> {
            Ok(PolicyId::default())
        }

        fn get_policy(&mut self, _id: PolicyId) -> Result<Self::Policy, PolicyStoreError> {
            Ok(SeqPolicy)
        }
    }

    impl Policy for SeqPolicy {
        type Action<'a> = Never;
        type SealCtx = Never;
        type Effect = Never;
        type Command<'a> = SeqCommand;

        fn call_rule(
            &self,
            command: &impl Command,
            facts: &mut impl crate::FactPerspective,
            _sink: &mut impl Sink<Self::Effect>,
            _placement: CommandPlacement,
        ) -> Result<Priority, PolicyError> {
            assert!(
                !matches!(command.parent(), Prior::Merge { .. }),
                "merges shouldn't be evaluated"
            );

            let data = command.bytes();

            // (q)uiet commmands do nothing to allow us to test commands which
            // do not modify facts.
            if !data.starts_with(b"q") {
                // For init and basic commands, append the id to the seq fact.
                let value = match facts
                    .query("seq", &Keys::default())
                    .expect("can query")
                    .as_deref()
                {
                    Some(seq) => [seq, b":", data].concat().into(),
                    None => data.into(),
                };
                facts
                    .insert("seq".into(), Keys::default(), value)
                    .expect("can insert");
            }

            Ok(match command.parent() {
                Prior::None => Priority::Init,
                Prior::Single(_) if data.starts_with(FINALIZE_PREFIX) => Priority::Finalize,
                // Use the last byte of the ID as priority, just so we can
                // properly see the effects of braiding.
                Prior::Single(_) => {
                    Priority::Basic(u32::from(*command.id().as_bytes().last().unwrap()))
                }
                Prior::Merge(..) => unreachable!(),
            })
        }

        fn call_action(
            &self,
            action: Self::Action<'_>,
            _facts: &mut impl Perspective,
            _sink: &mut impl Sink<Self::Effect>,
            _seal_ctx: &Self::SealCtx,
            _flavor_ctx: FlavorCtx<'_>,
        ) -> Result<(), PolicyError> {
            match action {}
        }

        fn merge<'a>(
            _target: &'a mut [u8],
            ids: MergeIds,
        ) -> Result<Self::Command<'a>, PolicyError> {
            let (left, right): (Address, Address) = ids.into();
            let parents = [*left.id.as_array(), *right.id.as_array()];
            let id = hash_for_testing_only(parents.as_flattened());

            Ok(SeqCommand::new(id, Prior::Merge(left, right)))
        }

        // No validation to allow `"a" "b" < "m"` in `graph!` dsl.
        const BYPASS_MERGE_VALIDATION_FOR_TESTING: bool = true;
    }

    impl SeqCommand {
        fn new(id: CmdId, prior: Prior<Address>) -> Self {
            let data = short_b58(id).into_boxed_str();
            Self { id, prior, data }
        }

        fn finalize(id: CmdId, prev: Address) -> Self {
            let cmd = Self::new(id, Prior::Single(prev));
            // SeqPolicy derives Priority::Finalize from the "fff" name prefix.
            assert!(
                cmd.data.as_bytes().starts_with(FINALIZE_PREFIX),
                "finalize commands must be named fff*"
            );
            cmd
        }
    }

    impl Command for SeqCommand {
        fn id(&self) -> CmdId {
            self.id
        }

        fn parent(&self) -> Prior<Address> {
            self.prior
        }

        fn policy(&self) -> Option<&[u8]> {
            // We don't actually need any policy bytes, but the
            // transaction/storage requires it on init commands.
            match self.prior {
                Prior::None => Some(b""),
                _ => None,
            }
        }

        fn bytes(&self) -> &[u8] {
            self.data.as_bytes()
        }
    }

    /// [`GraphBuilder`] and the associated macro [`graph`] provide an easy way
    /// to create a graph with a specific structure.
    struct GraphBuilder<SP: StorageProvider> {
        client: ClientState<SeqPolicyStore, SP>,
        trx: Transaction<SP, SeqPolicyStore>,
        max_cuts: HashMap<CmdId, MaxCut>,
        buffers: RuntimeBuffers<SP::Segment>,
    }

    impl<SP: StorageProvider> GraphBuilder<SP> {
        pub fn init(
            mut client: ClientState<SeqPolicyStore, SP>,
            ids: &[CmdId],
        ) -> Result<Self, ClientError> {
            let mut trx = Transaction::new(GraphId::transmute(ids[0]));
            let mut prior: Prior<Address> = Prior::None;
            let mut max_cuts = HashMap::new();
            let mut buffers = RuntimeBuffers::new();
            for (max_cut, &id) in ids.iter().enumerate() {
                let max_cut = MaxCut::new(max_cut as u64);
                let cmd = SeqCommand::new(id, prior);
                trx.add_commands(
                    &[cmd],
                    &mut client.provider,
                    &mut client.policy_store,
                    &mut NullSink,
                    &mut buffers,
                    &mem_spill,
                )?;
                max_cuts.insert(id, max_cut);
                prior = Prior::Single(Address { id, max_cut });
            }
            Ok(Self {
                client,
                trx,
                max_cuts,
                buffers,
            })
        }

        fn get_addr(&self, id: CmdId) -> Address {
            let max_cut = *self
                .max_cuts
                .get(&id)
                .unwrap_or_else(|| panic!("bad ID {id}"));
            Address { id, max_cut }
        }

        pub fn line(&mut self, prev: CmdId, ids: &[CmdId]) -> Result<(), ClientError> {
            let mut prev = self.get_addr(prev);
            for &id in ids {
                let cmd = SeqCommand::new(id, Prior::Single(prev));
                let max_cut = cmd.max_cut()?;
                self.trx.add_commands(
                    &[cmd],
                    &mut self.client.provider,
                    &mut self.client.policy_store,
                    &mut NullSink,
                    &mut self.buffers,
                    &mem_spill,
                )?;
                self.max_cuts.insert(id, max_cut);
                prev = Address { id, max_cut };
            }
            Ok(())
        }

        pub fn finalize(&mut self, prev: CmdId, id: CmdId) -> Result<(), ClientError> {
            let prev = self.get_addr(prev);
            let cmd = SeqCommand::finalize(id, prev);
            let max_cut = cmd.max_cut()?;
            self.trx.add_commands(
                &[cmd],
                &mut self.client.provider,
                &mut self.client.policy_store,
                &mut NullSink,
                &mut self.buffers,
                &mem_spill,
            )?;
            self.max_cuts.insert(id, max_cut);
            Ok(())
        }

        pub fn merge(
            &mut self,
            (left, right): (CmdId, CmdId),
            ids: &[CmdId],
        ) -> Result<(), ClientError> {
            let prior = Prior::Merge(self.get_addr(left), self.get_addr(right));
            let mergecmd = SeqCommand::new(ids[0], prior);
            let mut prev = mergecmd.address()?;
            self.max_cuts.insert(prev.id, prev.max_cut);
            self.trx.add_commands(
                &[mergecmd],
                &mut self.client.provider,
                &mut self.client.policy_store,
                &mut NullSink,
                &mut self.buffers,
                &mem_spill,
            )?;
            for &id in &ids[1..] {
                let cmd = SeqCommand::new(id, Prior::Single(prev));
                prev = cmd.address()?;
                self.max_cuts.insert(prev.id, prev.max_cut);
                self.trx.add_commands(
                    &[cmd],
                    &mut self.client.provider,
                    &mut self.client.policy_store,
                    &mut NullSink,
                    &mut self.buffers,
                    &mem_spill,
                )?;
            }
            Ok(())
        }

        pub fn flush(&mut self) {
            if let Some(p) = Option::take(&mut self.trx.perspective) {
                let seg = self
                    .client
                    .provider
                    .get_storage(self.trx.graph_id)
                    .unwrap()
                    .write(p)
                    .unwrap();
                self.trx
                    .heads
                    .insert(seg.head_id(), seg.head_location().unwrap());
            }
        }

        pub fn commit(&mut self) -> Result<(), ClientError> {
            let graph_id = self.trx.graph_id;
            let trx = mem::replace(&mut self.trx, Transaction::new(graph_id));
            assert!(trx.commit(
                &mut self.client.provider,
                &mut self.client.policy_store,
                &mut NullSink,
                &mut self.buffers,
                &mem_spill
            )?);
            Ok(())
        }
    }

    fn mkid<Tag: IdTag>(x: &str) -> Id<Tag> {
        x.parse().unwrap()
    }

    /// See tests for usage.
    macro_rules! graph {
        ( $client:expr ; $init:literal $($inits:literal )* ; $($rest:tt)*) => {{
            let mut gb = GraphBuilder::init($client, &[mkid($init), $(mkid($inits)),*]).unwrap();
            graph!(@ gb, $($rest)*);
            gb
        }};
        (@ $gb:ident, $prev:literal < $($id:literal)+; $($rest:tt)*) => {
            $gb.line(mkid($prev), &[$(mkid($id)),+]).unwrap();
            graph!(@ $gb, $($rest)*);
        };
        (@ $gb:ident, $l:literal $r:literal < $($id:literal)+; $($rest:tt)*) => {
            $gb.merge((mkid($l), mkid($r)), &[$(mkid($id)),+]).unwrap();
            graph!(@ $gb, $($rest)*);
        };
        (@ $gb:ident, $prev:literal < finalize $id:literal; $($rest:tt)*) => {
            $gb.finalize(mkid($prev), mkid($id)).unwrap();
            graph!(@ $gb, $($rest)*);
        };
        (@ $gb:ident, commit; $($rest:tt)*) => {
            $gb.commit().unwrap();
            graph!(@ $gb, $($rest)*);
        };
        (@ $gb:ident, ) => {
            $gb.flush();
        };
    }

    fn lookup(storage: &impl Storage, name: &str) -> Option<Bytes> {
        use crate::Query as _;
        // Read the committed fact cache, which is the braided state across all
        // graph heads (lazy merges keep the graph multi-head after commit, so
        // there is no single head segment whose facts represent the whole graph).
        let p = storage.fact_cache().unwrap();
        p.query(name, &[]).unwrap()
    }

    /// Number of committed graph heads.
    fn head_count(storage: &impl Storage) -> usize {
        storage.get_heads().unwrap().len()
    }

    /// The greatest `max_cut` across all committed graph heads.
    fn max_head_cut(storage: &impl Storage) -> MaxCut {
        storage
            .get_heads()
            .unwrap()
            .iter()
            .map(|la| la.max_cut)
            .max()
            .unwrap()
    }

    /// The sole committed graph head; panics if the graph is multi-head.
    fn sole_head(storage: &impl Storage) -> LocatedAddress {
        let heads = storage.get_heads().unwrap();
        assert_eq!(heads.len(), 1, "expected a single-head graph");
        heads.iter().next().unwrap()
    }

    #[test]
    fn test_simple() -> Result<(), StorageError> {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b";
            "a" < "c";
            "b" "c" < "ma";
            "b" < "d";
            "ma" "d" < "mb";
            commit;
        };
        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "simple");

        assert_eq!(sole_head(g).max_cut, MaxCut::new(3));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "a:b:d:c");

        Ok(())
    }

    #[test]
    fn test_complex() -> Result<(), StorageError> {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "1" "2" "3";
            "3" < "4" "6" "7";
            "3" < "5" "8";
            "6" "8" < "9" "aa"; commit;
            "7" < "a1" "a2";
            "aa" "a2" < "a3";
            "a3" < "a6" "a4";
            "a3" < "a7" "a5";
            "a4" "a5" < "a8";
            "9" < "42" "43";
            "42" < "45" "46";
            "45" < "47" "48";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "complex");

        // Lazy merges: the graph ends multi-head (a8 merge plus the 42/45/46/47/48
        // descendants of 9). The braided fact cache below reflects the full state.
        assert_eq!(head_count(g), 4);
        assert_eq!(max_head_cut(g), MaxCut::new(12));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(
            seq,
            "a:1:2:3:5:8:4:6:42:45:47:48:46:43:aa:7:a1:a2:a7:a6:a5:a4"
        );

        Ok(())
    }

    #[test]
    fn test_duplicates() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b" "c";
            "a" < "b";
            "b" < "c";
            "c" < "d";
            commit;
            "a" < "b";
            "b" < "c";
            "d" < "e";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "duplicates");

        assert_eq!(sole_head(g).max_cut, MaxCut::new(4));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "a:b:c:d:e");
    }

    /// A command repeated in one batch, while a perspective is open on top of
    /// its uncommitted segment, must be recognized as a duplicate.
    #[test]
    fn test_duplicate_beneath_open_perspective() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b";
            "a" < "x";
            "b" < "c";
            "a" < "b";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();
        assert_eq!(head_count(g), 2);

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq.matches('b').count(), 1, "seq={seq}");
    }

    /// A command repeated in one batch, while a merge perspective is open on
    /// top of its uncommitted segment, must be recognized as a duplicate.
    #[test]
    fn test_duplicate_beneath_open_merge_perspective() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b";
            "a" < "x";
            "b" "x" < "m";
            "a" < "b";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();
        assert_eq!(head_count(g), 1);

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq.matches('b').count(), 1, "seq={seq}");
    }

    /// Counts sink calls, so tests can check that every `begin` is closed.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CountingSink {
        begin: usize,
        commit: usize,
        rollback: usize,
    }

    impl Sink<Never> for CountingSink {
        fn begin(&mut self) {
            self.begin = self.begin.checked_add(1).unwrap();
        }
        fn consume(&mut self, effect: Never) {
            match effect {}
        }
        fn rollback(&mut self) {
            self.rollback = self.rollback.checked_add(1).unwrap();
        }
        fn commit(&mut self) {
            self.commit = self.commit.checked_add(1).unwrap();
        }
    }

    /// A command which changes its parent once the policy has read its data,
    /// so that `call_rule` succeeds but `add_command` fails.
    struct ShiftyCommand {
        inner: SeqCommand,
        evaluated: Cell<bool>,
    }

    impl ShiftyCommand {
        fn new(id: CmdId, prior: Prior<Address>) -> Self {
            Self {
                inner: SeqCommand::new(id, prior),
                evaluated: Cell::new(false),
            }
        }
    }

    impl Command for ShiftyCommand {
        fn id(&self) -> CmdId {
            self.inner.id()
        }

        fn parent(&self) -> Prior<Address> {
            if self.evaluated.get() {
                Prior::Single(Address {
                    id: mkid("bad"),
                    max_cut: MaxCut::new(0),
                })
            } else {
                self.inner.parent()
            }
        }

        fn policy(&self) -> Option<&[u8]> {
            self.inner.policy()
        }

        fn bytes(&self) -> &[u8] {
            self.evaluated.set(true);
            self.inner.bytes()
        }
    }

    /// Add `cmd` between `b2` and `d`, expecting failure, then check that the
    /// transaction is still usable and that `cmd` left no facts behind.
    fn check_failed_command_leaves_no_trace(
        cmd: impl Command,
        expected_sink: &CountingSink,
    ) -> ClientError {
        let client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut gb = GraphBuilder::init(client, &[mkid("a")]).unwrap();
        // Leave a perspective open with `b2` as its head.
        gb.line(mkid("a"), &[mkid("b"), mkid("b2")]).unwrap();

        let mut sink = CountingSink::default();
        let err = gb
            .trx
            .add_commands(
                &[cmd],
                &mut gb.client.provider,
                &mut gb.client.policy_store,
                &mut sink,
                &mut gb.buffers,
                &mem_spill,
            )
            .expect_err("command should fail");
        assert_eq!(&sink, expected_sink);

        gb.line(mkid("b2"), &[mkid("d")]).unwrap();
        gb.commit().unwrap();

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();
        let head: CmdId = mkid("d");
        assert_eq!(sole_head(g).id, head);
        let seq = lookup(g, "seq").unwrap();
        assert_eq!(std::str::from_utf8(&seq).unwrap(), "a:b:b2:d");

        err
    }

    /// A parent with the right ID but the wrong max cut is not the head of the
    /// current perspective, so the command must be refused before it runs.
    #[test]
    fn test_parent_max_cut_mismatch() {
        let parent = Address {
            id: mkid("b2"),
            max_cut: MaxCut::new(7),
        };
        let cmd = SeqCommand::new(mkid("c"), Prior::Single(parent));
        let err = check_failed_command_leaves_no_trace(cmd, &CountingSink::default());
        assert_matches!(err, ClientError::NoSuchParent(id) if id == parent.id);
    }

    /// If `add_command` fails after the rule has run, the rule's fact writes
    /// must be reverted and the sink rolled back.
    #[test]
    fn test_failed_add_command_is_reverted() {
        let parent = Address {
            id: mkid("b2"),
            max_cut: MaxCut::new(2),
        };
        let cmd = ShiftyCommand::new(mkid("c"), Prior::Single(parent));
        let err = check_failed_command_leaves_no_trace(
            cmd,
            &CountingSink {
                begin: 1,
                commit: 0,
                rollback: 1,
            },
        );
        assert_matches!(
            err,
            ClientError::StorageError(StorageError::PerspectiveHeadMismatch)
        );
    }

    /// As [`test_failed_add_command_is_reverted`], for the init command.
    #[test]
    fn test_failed_init_add_command_rolls_back_sink() {
        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut trx = Transaction::new(mkid("a"));
        let mut sink = CountingSink::default();
        let err = trx
            .add_commands(
                &[ShiftyCommand::new(mkid("a"), Prior::None)],
                &mut client.provider,
                &mut client.policy_store,
                &mut sink,
                &mut RuntimeBuffers::new(),
                &mem_spill,
            )
            .expect_err("init should fail");
        assert_matches!(
            err,
            ClientError::StorageError(StorageError::PerspectiveHeadMismatch)
        );
        assert_eq!(
            sink,
            CountingSink {
                begin: 1,
                commit: 0,
                rollback: 1,
            }
        );
    }

    #[test]
    fn test_mid_braid_1() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b" "c" "d" "e" "f" "g";
            "d" < "h" "i" "j";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "mid_braid_1");

        // Lazy merges: the two branches from `d` (e/f/g and h/i/j) stay as two
        // separate heads (no synthetic merge command). The braided fact cache
        // below still reflects the full merged state.
        assert_eq!(head_count(g), 2);
        assert_eq!(max_head_cut(g), MaxCut::new(6));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "a:b:c:d:h:i:j:e:f:g");
    }

    #[test]
    fn test_mid_braid_2() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b" "c" "d" "h" "i" "j";
            "d" < "e" "f" "g";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "mid_braid_2");

        // Lazy merges: two separate heads (h/i/j and e/f/g branches from `d`).
        assert_eq!(head_count(g), 2);
        assert_eq!(max_head_cut(g), MaxCut::new(6));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "a:b:c:d:h:i:j:e:f:g");
    }

    #[test]
    fn test_sequential_finalize() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b" "c" "d" "e" "f" "g";
            "d" < "h" "i" "j";
            "e" < finalize "fff1";
            "fff1" < "x" "y";
            "y" < finalize "fff2";
            commit;
        };

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "finalize_success");

        // Lazy merges: branches from `e` (the fff1->x->y->fff2 finalize chain
        // and f/g) and from `d` (h/i/j) remain as separate heads.
        assert_eq!(head_count(g), 3);
        assert_eq!(max_head_cut(g), MaxCut::new(8));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "a:b:c:d:e:fff1:x:y:fff2:h:i:j:f:g");
    }

    #[test]
    fn test_parallel_finalize() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b" "c" "d" "e" "f" "g";
            "d" < "h" "i" "j";
            "e" < finalize "fff1";
            "i" < finalize "fff2";
        };
        let err = gb.commit().expect_err("merge should fail");
        assert_matches!(err, ClientError::ParallelFinalize);
    }

    /// Priorities are derived at ingest — structurally for merge and init
    /// commands, from the command body by the policy for evaluated commands —
    /// and persisted. The plumbing is untyped (`add_command` accepts any
    /// [`Priority`]), so walk every stored command and check its priority
    /// against an independent derivation, including on the collapse merges
    /// that `commit` creates.
    #[test]
    fn test_stored_priorities_are_derived_locally() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b";
            "a" < "c";
            "b" "c" < "ma";
            "ma" < finalize "fff1";
            commit;
        };
        let g = gb.client.provider.get_storage(mkid("a")).unwrap();

        // Walk every segment reachable from the heads.
        let mut queue: Vec<Location> = g
            .get_heads()
            .unwrap()
            .iter()
            .map(LocatedAddress::location)
            .collect();
        let mut seen = std::collections::HashSet::new();
        // One count per kind: [init, merge, basic, finalize].
        let mut counts = [0usize; 4];
        while let Some(loc) = queue.pop() {
            if !seen.insert(loc.segment) {
                continue;
            }
            let segment = g.get_segment(loc).unwrap();
            queue.extend(segment.prior());

            let first = segment.first_location();
            let last = segment.head_location().unwrap();
            for mc in first.max_cut.get()..=last.max_cut.get() {
                let at = Location::new(first.segment, MaxCut::new(mc));
                let cmd = segment.get_command(at).unwrap();
                let stored = cmd.priority();
                let (expected, kind) = match cmd.parent() {
                    Prior::None => (Priority::Init, 0),
                    Prior::Merge(..) => (Priority::Merge, 1),
                    // SeqPolicy's derivation rule: "fff" names finalize,
                    // everything else is Basic(last byte of the id).
                    Prior::Single(_) if cmd.bytes().starts_with(FINALIZE_PREFIX) => {
                        (Priority::Finalize, 3)
                    }
                    Prior::Single(_) => (
                        Priority::Basic(u32::from(*cmd.id().as_bytes().last().unwrap())),
                        2,
                    ),
                };
                assert_eq!(
                    stored,
                    expected,
                    "command {} stored priority must be derived locally",
                    cmd.id()
                );
                counts[kind] = counts[kind].checked_add(1).unwrap();
            }
        }
        // Every priority kind must have been exercised by the walk.
        assert!(
            counts.iter().all(|&c| c > 0),
            "priority kind not covered: {counts:?}"
        );
    }

    /// Build a [`CmdId`] deterministically from a counter value.
    fn id_from_u64(n: u64) -> CmdId {
        hash_for_testing_only(&n.to_le_bytes())
    }

    /// Builds a committed graph: init `0`, plus one sibling tip per element
    /// of `sibs` (each a child of init), ingested in the given order.
    fn client_with_sibling_heads(
        sibs: &[u64],
    ) -> (ClientState<SeqPolicyStore, MemStorageProvider>, GraphId) {
        let init_id: CmdId = id_from_u64(0);
        let graph_id = GraphId::transmute(init_id);
        let init_addr = Address {
            id: init_id,
            max_cut: MaxCut::new(0),
        };

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut trx = Transaction::new(graph_id);
        let mut buffers = RuntimeBuffers::new();

        trx.add_commands(
            &[SeqCommand::new(init_id, Prior::None)],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("init must succeed");

        for &i in sibs {
            let cmd = SeqCommand::new(id_from_u64(i), Prior::Single(init_addr));
            trx.add_commands(
                &[cmd],
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("sibling ingest must succeed");
        }

        assert!(
            trx.commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("commit must succeed")
        );
        (client, graph_id)
    }

    /// Ingests a single command on top of `parent` and commits it.
    fn extend_and_commit(
        client: &mut ClientState<SeqPolicyStore, MemStorageProvider>,
        graph_id: GraphId,
        id: u64,
        parent: Address,
    ) {
        let mut trx = Transaction::new(graph_id);
        let mut buffers = RuntimeBuffers::new();
        let cmd = SeqCommand::new(id_from_u64(id), Prior::Single(parent));
        trx.add_commands(
            &[cmd],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("extend ingest must succeed");
        assert!(
            trx.commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("extend commit must succeed")
        );
    }

    /// A single-head graph advertises its head itself.
    #[test]
    fn test_hello_head_single_head() {
        let (mut client, graph_id) = client_with_sibling_heads(&[1]);
        let expected = client.head_address(graph_id).unwrap();
        assert_eq!(client.hello_head(graph_id).unwrap(), expected);
    }

    /// Peers holding the same head set compute the same virtual head, no
    /// matter what order they ingested the tips in — and the virtual head is
    /// not a real command in either graph.
    #[test]
    fn test_hello_head_deterministic_across_ingest_order() {
        let (mut a, graph_id) = client_with_sibling_heads(&[1, 2, 3]);
        let (mut b, _) = client_with_sibling_heads(&[3, 1, 2]);

        let advertised = a.hello_head(graph_id).unwrap();
        assert_eq!(advertised, b.hello_head(graph_id).unwrap());

        let mut buffer = TraversalBuffer::new();
        let storage = a.provider.get_storage(graph_id).unwrap();
        assert!(
            storage
                .get_location(advertised, &mut buffer)
                .unwrap()
                .is_none()
        );
    }

    /// The virtual head equals the merge that `collapse_heads` materializes
    /// from the same head set — the property that lets a peer who already
    /// collapsed these heads recognize the advertisement.
    #[test]
    fn test_hello_head_matches_materialized_collapse() {
        let (mut client, graph_id) = client_with_sibling_heads(&[1, 2, 3]);
        let advertised = client.hello_head(graph_id).unwrap();

        let mut buffers = RuntimeBuffers::new();
        let storage = client.provider.get_storage(graph_id).unwrap();
        let heads = storage.get_heads().unwrap().clone();
        let loc = collapse_heads::<_, _, MemSpill, _>(
            storage,
            &mut client.policy_store,
            heads,
            &mut buffers,
            &mem_spill,
        )
        .unwrap();

        let segment = storage.get_segment(loc).unwrap();
        assert_eq!(segment.head_id(), advertised.id);
        assert_eq!(loc.max_cut, advertised.max_cut);
    }

    #[test]
    fn test_should_sync_on_hello() {
        let (mut publisher, graph_id) = client_with_sibling_heads(&[1, 2]);
        let advertised = publisher.hello_head(graph_id).unwrap();
        let mut buffer = TraversalBuffer::new();

        // Same head set: the peer computes the same virtual head.
        let (mut same, _) = client_with_sibling_heads(&[2, 1]);
        assert!(
            !same
                .should_sync_on_hello(graph_id, advertised, &mut buffer)
                .unwrap()
        );

        // Behind: a peer missing part of the publisher's state syncs.
        let (mut behind, _) = client_with_sibling_heads(&[1]);
        assert!(
            behind
                .should_sync_on_hello(graph_id, advertised, &mut buffer)
                .unwrap()
        );

        // Missing graph: sync.
        let mut fresh = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        assert!(
            fresh
                .should_sync_on_hello(graph_id, advertised, &mut buffer)
                .unwrap()
        );

        // Ahead through collapse: a peer that materialized and committed the
        // same merge (what an action does) and moved past it recognizes the
        // advertised command as part of its graph.
        let (mut ahead, _) = client_with_sibling_heads(&[1, 2]);
        {
            let mut buffers = RuntimeBuffers::new();
            let storage = ahead.provider.get_storage(graph_id).unwrap();
            let heads = storage.get_heads().unwrap().clone();
            let loc = collapse_heads::<_, _, MemSpill, _>(
                storage,
                &mut ahead.policy_store,
                heads,
                &mut buffers,
                &mem_spill,
            )
            .unwrap();
            let segment = storage.get_segment(loc).unwrap();
            let facts = segment.facts().unwrap();
            storage
                .commit_heads(
                    HeadSet::single(LocatedAddress {
                        id: segment.head_id(),
                        segment: loc.segment,
                        max_cut: loc.max_cut,
                    }),
                    facts,
                )
                .unwrap();
        }
        extend_and_commit(&mut ahead, graph_id, 9, advertised);
        assert_ne!(ahead.hello_head(graph_id).unwrap(), advertised);
        assert!(
            !ahead
                .should_sync_on_hello(graph_id, advertised, &mut buffer)
                .unwrap()
        );

        // Extended head: a peer that extended one of the publisher's heads
        // fails both checks — the accepted false positive costing one sync
        // that transfers nothing.
        let (mut extended, _) = client_with_sibling_heads(&[1, 2]);
        let sibling = Address {
            id: id_from_u64(1),
            max_cut: MaxCut::new(1),
        };
        extend_and_commit(&mut extended, graph_id, 7, sibling);
        assert!(
            extended
                .should_sync_on_hello(graph_id, advertised, &mut buffer)
                .unwrap()
        );
    }

    /// The head set is unbounded: ingest more divergent tips (all children of
    /// init) than the old fixed capacity of 512 and assert that both ingest
    /// and commit succeed, with every tip in the committed head set.
    #[test]
    fn test_many_divergent_heads() {
        const HEADS: u64 = 600;

        let init_id: CmdId = id_from_u64(0);
        let graph_id = GraphId::transmute(init_id);
        let init_addr = Address {
            id: init_id,
            max_cut: MaxCut::new(0),
        };

        let init_cmd = SeqCommand::new(init_id, Prior::None);

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut trx = Transaction::new(graph_id);
        let mut buffers = RuntimeBuffers::new();

        // Ingest the init command to create the graph.
        trx.add_commands(
            &[init_cmd],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("init must succeed");

        // Ingest siblings of init, each with Prior::Single(init_addr) and a
        // distinct id, yielding HEADS divergent tips.
        for i in 1u64..=HEADS {
            let id = id_from_u64(i);
            let cmd = SeqCommand::new(id, Prior::Single(init_addr));
            trx.add_commands(
                &[cmd],
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("sibling ingest must succeed");
        }

        assert!(
            trx.commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("commit must succeed")
        );

        let storage = client.provider.get_storage(graph_id).unwrap();
        assert_eq!(storage.get_heads().unwrap().len(), HEADS as usize);
    }

    /// Ingest a couple commands, call `flush`, and assert `session_heads`
    /// yields the expected tip and that the tip is resolvable in storage.
    #[test]
    fn test_flush_session_heads() {
        let a: CmdId = id_from_u64(0);
        let b: CmdId = id_from_u64(1);
        let c: CmdId = id_from_u64(2);
        let graph_id = GraphId::transmute(a);

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut trx = Transaction::new(graph_id);
        let mut buffers = RuntimeBuffers::new();

        // a (init) -> b -> c, a single linear chain. The sole tip is `c`.
        let init = SeqCommand::new(a, Prior::None);
        let cmd_b = SeqCommand::new(
            b,
            Prior::Single(Address {
                id: a,
                max_cut: MaxCut::new(0),
            }),
        );
        let cmd_c = SeqCommand::new(
            c,
            Prior::Single(Address {
                id: b,
                max_cut: MaxCut::new(1),
            }),
        );
        trx.add_commands(
            &[init, cmd_b, cmd_c],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("add_commands must succeed");

        // Before flush, the in-flight perspective holds the tip (it is not yet
        // written to a segment).
        let storage = client.provider.get_storage(graph_id).unwrap();
        trx.flush(storage).expect("flush must succeed");

        // The frontier is the single tip `c`.
        let cache = PeerCache::new();
        let heads: Vec<LocatedAddress> = trx.session_heads(&cache).session_iter().collect();
        assert_eq!(heads.len(), 1, "expected a single tip, got {heads:?}");
        assert_eq!(heads[0].id, c, "tip should be the last command");

        // The tip is now resolvable in storage (written by flush).
        let storage = client.provider.get_storage(graph_id).unwrap();
        let loc = storage
            .get_location_from(
                heads[0].location(),
                Address {
                    id: c,
                    max_cut: MaxCut::new(2),
                },
                &mut buffers.traversal.primary,
            )
            .unwrap();
        assert!(loc.is_some(), "flushed tip must be resolvable in storage");
    }

    /// `SyncRequester::poll` must advertise the transaction's flushed,
    /// uncommitted frontier when given session heads, with the durable
    /// cache read-only.
    #[test]
    fn test_poll_advertises_session_heads() {
        use crate::sync::{
            MAX_SYNC_MESSAGE_SIZE, PeerCache, SyncRequestMessage, SyncRequester, wire::SyncType,
        };

        let a: CmdId = id_from_u64(0);
        let b: CmdId = id_from_u64(1);
        let c: CmdId = id_from_u64(2);
        let graph_id = GraphId::transmute(a);

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut buffers = RuntimeBuffers::new();

        // Commit `a` so the graph exists.
        let mut trx = Transaction::new(graph_id);
        let init = SeqCommand::new(a, Prior::None);
        trx.add_commands(
            &[init],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("init must succeed");
        trx.commit(
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("commit must succeed");

        // Ingest b -> c in an open transaction and flush; `c` is the
        // in-flight tip, present in storage but not committed.
        let mut trx = Transaction::new(graph_id);
        let cmd_b = SeqCommand::new(
            b,
            Prior::Single(Address {
                id: a,
                max_cut: MaxCut::new(0),
            }),
        );
        let cmd_c = SeqCommand::new(
            c,
            Prior::Single(Address {
                id: b,
                max_cut: MaxCut::new(1),
            }),
        );
        trx.add_commands(
            &[cmd_b, cmd_c],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("ingest must succeed");
        let storage = client.provider.get_storage(graph_id).unwrap();
        trx.flush(storage).expect("flush must succeed");

        let cache = PeerCache::new();
        let mut syncer = SyncRequester::new(graph_id, aranya_crypto::Rng);
        let mut target = [0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, sent) = syncer
            .poll(
                &mut target,
                &mut client.provider,
                trx.session_heads(&cache),
                aranya_crypto::Rng,
            )
            .expect("poll must succeed");
        assert!(sent > 0, "sample must not be empty");

        let (message, _): (SyncType, &[u8]) =
            postcard::take_from_bytes(&target[..len]).expect("message must decode");
        let SyncType::Poll {
            request: SyncRequestMessage::SyncRequest { commands, .. },
        } = message
        else {
            panic!("expected a poll sync request, got {message:?}");
        };
        assert!(
            commands.iter().any(|addr| addr.id == c),
            "sample must advertise the in-flight tip: {commands:?}"
        );
    }

    /// The durable `PeerCache` derives locations from committed storage,
    /// so a flushed-but-uncommitted command cannot enter it.
    #[test]
    fn test_peer_cache_rejects_uncommitted() {
        use crate::sync::PeerCache;

        let a: CmdId = id_from_u64(0);
        let b: CmdId = id_from_u64(1);
        let graph_id = GraphId::transmute(a);
        let addr_a = Address {
            id: a,
            max_cut: MaxCut::new(0),
        };
        let addr_b = Address {
            id: b,
            max_cut: MaxCut::new(1),
        };

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut buffers = RuntimeBuffers::new();

        // Commit `a`, then flush (but do not commit) `b`.
        let mut trx = Transaction::new(graph_id);
        let init = SeqCommand::new(a, Prior::None);
        trx.add_commands(
            &[init],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("init must succeed");
        trx.commit(
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("commit must succeed");

        let mut trx = Transaction::new(graph_id);
        let cmd_b = SeqCommand::new(b, Prior::Single(addr_a));
        trx.add_commands(
            &[cmd_b],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("ingest must succeed");
        let storage = client.provider.get_storage(graph_id).unwrap();
        trx.flush(storage).expect("flush must succeed");

        // `b` is in storage (flushed) but not committed: the cache must
        // ignore it.
        let mut cache = PeerCache::new();
        cache
            .add_command(
                storage,
                addr_b,
                &mut buffers.traversal.primary,
                aranya_crypto::Rng,
            )
            .expect("add_command must not error");
        assert!(
            cache.heads().is_empty(),
            "uncommitted command must not enter the cache: {:?}",
            cache.heads()
        );

        // Committed `a` is accepted.
        cache
            .add_command(
                storage,
                addr_a,
                &mut buffers.traversal.primary,
                aranya_crypto::Rng,
            )
            .expect("add_command must not error");
        assert_eq!(cache.heads().len(), 1);
        assert_eq!(cache.heads()[0].id, a);

        // Once committed, `b` is accepted and supersedes its ancestor `a`.
        trx.commit(
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("commit must succeed");
        let storage = client.provider.get_storage(graph_id).unwrap();
        cache
            .add_command(
                storage,
                addr_b,
                &mut buffers.traversal.primary,
                aranya_crypto::Rng,
            )
            .expect("add_command must not error");
        assert_eq!(cache.heads().len(), 1);
        assert_eq!(cache.heads()[0].id, b);
    }

    #[test]
    fn test_concurrent_transaction_rejected() {
        let a: CmdId = id_from_u64(0);
        let b: CmdId = id_from_u64(1);
        let c: CmdId = id_from_u64(2);
        let graph_id = GraphId::transmute(a);

        let mut client = ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
        let mut buffers = RuntimeBuffers::new();

        let addr_a = Address {
            id: a,
            max_cut: MaxCut::new(0),
        };
        let init = SeqCommand::new(a, Prior::None);
        let cmd_b = SeqCommand::new(b, Prior::Single(addr_a));
        let cmd_c = SeqCommand::new(c, Prior::Single(addr_a));

        // Initialize and commit the graph so both transactions start from `a`.
        let mut trx0 = Transaction::new(graph_id);
        trx0.add_commands(
            &[init],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("init add_commands must succeed");
        assert!(
            trx0.commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("init commit must succeed")
        );

        // trx1 starts first (capturing the committed head-set stamp)...
        let mut trx1 = Transaction::new(graph_id);
        trx1.add_commands(
            &[cmd_b],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("trx1 add_commands must succeed");

        // ...then trx2 commits in between.
        let mut trx2 = Transaction::new(graph_id);
        trx2.add_commands(
            &[cmd_c],
            &mut client.provider,
            &mut client.policy_store,
            &mut NullSink,
            &mut buffers,
            &mem_spill,
        )
        .expect("trx2 add_commands must succeed");
        assert!(
            trx2.commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect("trx2 commit must succeed")
        );

        // trx1 must now be rejected.
        let err = trx1
            .commit(
                &mut client.provider,
                &mut client.policy_store,
                &mut NullSink,
                &mut buffers,
                &mem_spill,
            )
            .expect_err("trx1 commit must fail after trx2 committed");
        assert_matches!(err, ClientError::ConcurrentTransaction);
    }

    #[test]
    fn test_merge_bug() -> Result<(), StorageError> {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "i";
            "i" < "j";
            "j" < "qo1";
            "j" < "qa1";
            "qo1" "qa1" < "m1";
            "m1" < "qo2";
            "m1" < "qa2";
            "qo2" "qa2" < "m2";
            "m2" < "h";
            commit;
        };
        let g = gb.client.provider.get_storage(mkid("i")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "merge-bug");

        assert_eq!(sole_head(g).max_cut, MaxCut::new(6));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "i:j:h");

        Ok(())
    }

    #[test]
    fn test_linear_bug() -> Result<(), StorageError> {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "i";
            "i" < "j";
            commit;
            "j" < "qa" "qb";
            commit;
            "qa" < "c";
            "qb" "c" < "m";
            commit;
        };
        let g = gb.client.provider.get_storage(mkid("i")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "linear-bug");

        assert_eq!(sole_head(g).max_cut, MaxCut::new(4));

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert_eq!(seq, "i:j:c");

        Ok(())
    }

    #[test]
    fn test_fact_convergence_bug() -> Result<(), StorageError> {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "i";
            "i" < "a" "b";
            "i" < "c";
            "a" "c" < "m1";
            "m1" "b" < "m2";
            commit;
        };
        let g = gb.client.provider.get_storage(mkid("i")).unwrap();

        #[cfg(feature = "graphviz")]
        graphviz::dot(g, "fact-convergence-bug");

        let seq = lookup(g, "seq").unwrap();
        let seq = std::str::from_utf8(&seq).unwrap();
        assert!(
            "iabc".chars().all(|c| seq.contains(c)),
            "fact missing from {seq:?}"
        );

        Ok(())
    }

    /// A merge whose parents are an ancestor/descendant pair (or the same
    /// command) must be rejected. Otherwise the braid replays the ancestor on
    /// top of facts that already include it.
    #[test]
    fn test_merge_rejects_ancestor_pair() {
        for (l, r) in [
            ("a", "e"),
            ("e", "a"),
            ("b", "d"),
            ("b", "e"),
            ("c", "e"),
            ("d", "e"),
            ("e", "d"),
            ("e", "e"),
        ] {
            let mut gb = graph! {
                ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
                "a";
                "a" < "b" "c" "d" "e";
                commit;
            };
            let res = gb.merge((mkid(l), mkid(r)), &[mkid("m")]);
            assert!(
                matches!(res, Err(ClientError::InvalidMerge(_))),
                "merge({l},{r}) -> {res:?}"
            );
            gb.commit().unwrap();

            let g = gb.client.provider.get_storage(mkid("a")).unwrap();
            let seq = lookup(g, "seq").unwrap();
            assert_eq!(&*seq, b"a:b:c:d:e", "merge({l},{r})");
            assert_eq!(head_count(g), 1, "merge({l},{r})");
        }
    }

    /// Same as [`test_merge_rejects_ancestor_pair`], across a finalize
    /// command. Previously `merge(c, x)` replayed `c` after the finalize, and
    /// `merge(a, x)` tripped a debug assertion in the braid.
    #[test]
    fn test_merge_rejects_ancestor_pair_across_finalize() {
        for (l, r) in [("a", "fff1"), ("b", "fff1"), ("a", "x"), ("c", "x")] {
            let mut gb = graph! {
                ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
                "a";
                "a" < "b" "c";
                "c" < finalize "fff1";
                "fff1" < "x";
                commit;
            };
            let res = gb.merge((mkid(l), mkid(r)), &[mkid("m")]);
            assert!(
                matches!(res, Err(ClientError::InvalidMerge(_))),
                "merge({l},{r}) -> {res:?}"
            );
            gb.commit().unwrap();

            let g = gb.client.provider.get_storage(mkid("a")).unwrap();
            let seq = lookup(g, "seq").unwrap();
            assert_eq!(&*seq, b"a:b:c:fff1:x", "merge({l},{r})");
        }
    }

    /// Concurrent parents are still accepted.
    #[test]
    fn test_merge_accepts_concurrent_pair() {
        let mut gb = graph! {
            ClientState::new(SeqPolicyStore, MemStorageProvider::default(), None);
            "a";
            "a" < "b";
            "a" < "c";
            commit;
        };
        gb.merge((mkid("b"), mkid("c")), &[mkid("m")]).unwrap();
        gb.commit().unwrap();

        let g = gb.client.provider.get_storage(mkid("a")).unwrap();
        assert_eq!(head_count(g), 1);
    }

    #[cfg(feature = "graphviz")]
    mod graphviz {
        #![allow(clippy::unwrap_used)]

        use std::{
            collections::{HashSet, VecDeque},
            fs::File,
            io::BufWriter,
        };

        use dot_writer::{Attributes as _, DotWriter, Style};

        use crate::{
            Command as _, CommandExt as _, FactIndexExtra, Location, Prior, Query, Segment as _,
            Storage, testing::short_b58,
        };

        fn loc(location: impl Into<Location>) -> String {
            let location = location.into();
            format!("\"{}:{}\"", location.segment, location.max_cut)
        }

        fn get_seq(p: &impl Query) -> String {
            p.query("seq", &[]).unwrap().map_or(String::new(), |seq| {
                String::from_utf8(seq.into_vec()).unwrap()
            })
        }

        fn get_segments(storage: &impl Storage) -> Vec<Location> {
            let mut locations = Vec::new();
            let mut seen_segments = HashSet::new();
            let mut segment_queue = VecDeque::new();
            // Lazy merges keep the graph multi-head; walk back from every head.
            for head in storage.get_heads().unwrap().iter() {
                segment_queue.push_back(head.location());
            }
            while let Some(location) = segment_queue.pop_front() {
                if !seen_segments.insert(location.segment) {
                    continue;
                }
                let segment = storage.get_segment(location).unwrap();
                segment_queue.extend(segment.prior());
                locations.push(location);
            }
            locations.sort_by_key(|loc| loc.segment);
            locations
        }

        fn dotwrite(storage: &impl Storage<FactIndex: FactIndexExtra>, out: &mut DotWriter) {
            let mut graph = out.digraph();
            graph
                .graph_attributes()
                .set("compound", "true", false)
                .set("rankdir", "RL", false)
                .set_style(Style::Filled)
                .set("color", "grey", false);
            graph
                .node_attributes()
                .set("shape", "square", false)
                .set_style(Style::Filled)
                .set("color", "lightgrey", false);

            let mut seen_facts = HashSet::new();
            let mut external_facts = Vec::new();

            let segments = get_segments(storage);

            for &location in &segments {
                let segment = storage.get_segment(location).unwrap();

                let mut cluster = graph.cluster();
                match segment.prior() {
                    Prior::None => {
                        cluster.graph_attributes().set("color", "green", false);
                    }
                    Prior::Single(..) => {}
                    Prior::Merge(..) => {
                        cluster.graph_attributes().set("color", "crimson", false);
                    }
                }

                // Draw commands and edges between commands within the segment.
                for (i, cmd) in segment
                    .get_from(segment.first_location())
                    .into_iter()
                    .enumerate()
                {
                    {
                        let mut node =
                            cluster.node_named(loc((segment.index(), cmd.max_cut().unwrap())));
                        node.set_label(&short_b58(cmd.id()));
                        match cmd.parent() {
                            Prior::None => {
                                node.set("shape", "house", false);
                            }
                            Prior::Single(..) => {}
                            Prior::Merge(..) => {
                                node.set("shape", "hexagon", false);
                            }
                        }
                    }
                    if i > 0 {
                        let previous = cmd.max_cut().unwrap().decremented().expect("i must be > 0");
                        cluster.edge(
                            loc((segment.index(), cmd.max_cut().unwrap())),
                            loc((segment.index(), previous)),
                        );
                    }
                }

                // Draw edges to previous segments.
                let first = loc(segment.first_location());
                for p in segment.prior() {
                    cluster.edge(&first, loc(p));
                }

                // Draw fact index for this segment.
                let facts = segment.facts().unwrap();
                let curr = facts.name();
                cluster
                    .node_named(curr.clone())
                    .set_label(&get_seq(&facts))
                    .set("shape", "cylinder", false)
                    .set("color", "black", false)
                    .set("style", "solid", false);
                cluster
                    .edge(loc(segment.head_location().unwrap()), &curr)
                    .attributes()
                    .set("color", "red", false);

                seen_facts.insert(curr);

                // Make sure prior facts of fact index will get processed later.
                let mut prior = facts.prior().unwrap();
                while let Some(node) = prior {
                    let name = node.name();
                    if !seen_facts.insert(name) {
                        break;
                    }
                    prior = node.prior().unwrap();
                    external_facts.push(node);
                }
            }

            graph
                .node_attributes()
                .set("shape", "cylinder", false)
                .set("color", "black", false)
                .set("style", "solid", false);

            for fact in external_facts {
                // Draw nodes for fact indices not directly associated with a segment.
                graph.node_named(fact.name()).set_label(&get_seq(&fact));

                // Draw edge to prior facts.
                if let Some(prior) = fact.prior().unwrap() {
                    graph
                        .edge(fact.name(), prior.name())
                        .attributes()
                        .set("color", "blue", false);
                }
            }

            // Draw edges to prior facts for fact indices in segments.
            for &location in &segments {
                let segment = storage.get_segment(location).unwrap();
                let facts = segment.facts().unwrap();
                if let Some(prior) = facts.prior().unwrap() {
                    graph
                        .edge(facts.name(), prior.name())
                        .attributes()
                        .set("color", "blue", false);
                }
            }

            // Draw HEAD indicator with an edge to each graph head.
            graph.node_named("HEAD").set("shape", "none", false);
            for head in storage.get_heads().unwrap().iter() {
                graph.edge("HEAD", loc(head.location()));
            }
        }

        pub fn dot(storage: &impl Storage<FactIndex: FactIndexExtra>, name: &str) {
            std::fs::create_dir_all(".ignore").unwrap();
            dotwrite(
                storage,
                &mut DotWriter::from(&mut BufWriter::new(
                    File::create(format!(".ignore/{name}.dot")).unwrap(),
                )),
            );
        }
    }
}
