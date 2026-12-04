use core::{fmt, iter::DoubleEndedIterator};

use aranya_crypto::Csprng;
use buggy::Bug;

use crate::{
    Address, CmdId, Command, FlavorCtx, GraphId, LocatedAddress, PeerCache, Perspective as _,
    Policy, PolicyError, PolicyStore, PolicyStoreError, Segment as _, Sink, Storage as _,
    StorageError, StorageProvider, TraversalBuffer,
    storage::{HeadSet, Spill},
};

pub(crate) mod braiding; // exposed for `buffers.rs` (StrandHeap)
mod buffers;
pub(crate) mod convergence_map; // exposed for `buffers.rs` (ConvergenceStorage)
mod session;
mod transaction;

pub(crate) use buffers::BraidBuffer;
pub use buffers::RuntimeBuffers;

pub use self::{session::Session, transaction::Transaction};

/// An error returned by the runtime client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("no such parent: {0}")]
    NoSuchParent(CmdId),
    #[error("policy store error: {0}")]
    PolicyStoreError(#[from] PolicyStoreError),
    #[error("policy error: {0}")]
    PolicyError(#[from] PolicyError),
    #[error("storage error: {0}")]
    StorageError(#[from] StorageError),
    #[error("init error")]
    InitError,
    #[error("could not deserialize session command")]
    SessionDeserialize,
    /// Attempted to braid two parallel finalize commands together.
    ///
    /// Policy must be designed such that two parallel finalize commands are never produced.
    ///
    /// Currently, this is practically an unrecoverable error. You must wipe all graphs containing
    /// the "bad" finalize command and resync from the "good" clients. Otherwise, your network will
    /// split into two separate graph states which can never successfully sync.
    #[error("found parallel finalize commands during braid")]
    ParallelFinalize,
    #[error("invalid merge command")]
    InvalidMerge(#[from] InvalidMerge),
    #[error("concurrent transaction usage")]
    ConcurrentTransaction,
    #[error("this client cannot author commands")]
    NotAnAuthor,
    #[error(transparent)]
    Bug(#[from] Bug),
}

/// Describes an invalid merge command.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidMerge {
    #[error("the parents are the same")]
    EqualParents,
    #[error("the parents are not in the correct order")]
    UnorderedParents,
    #[error("the parents are sequential")]
    SequentialParents,
    #[error("the ID is not correct")]
    BadId,
}

/// Keeps track of client graph state.
///
/// - `PS` should be an implementation of [`PolicyStore`].
/// - `SP` should be an implementation of [`StorageProvider`].
pub struct ClientState<PS: PolicyStore, SP> {
    policy_store: PS,
    provider: SP,
    seal_ctx: Option<<PS::Policy as Policy>::SealCtx>,
}

// Manual Debug impl to exclude `buffers` (large, not useful in debug output).
impl<PS: PolicyStore + fmt::Debug, SP: fmt::Debug> fmt::Debug for ClientState<PS, SP> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("policy_store", &self.policy_store)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl<PS: PolicyStore, SP> ClientState<PS, SP> {
    /// Creates a `ClientState`.
    pub const fn new(
        policy_store: PS,
        provider: SP,
        seal_ctx: Option<<PS::Policy as Policy>::SealCtx>,
    ) -> Self {
        Self {
            policy_store,
            provider,
            seal_ctx,
        }
    }

    /// Provide access to the [`StorageProvider`].
    pub fn provider(&mut self) -> &mut SP {
        &mut self.provider
    }
}

impl<PS, SP> ClientState<PS, SP>
where
    PS: PolicyStore,
    SP: StorageProvider,
{
    /// Create a new graph (AKA Team). This graph will start with the initial policy
    /// provided which must be compatible with the policy store PS. The `payload` is the initial
    /// init message that will bootstrap the graph facts. Effects produced when processing
    /// the payload are emitted to the sink.
    pub fn new_graph(
        &mut self,
        policy_data: &[u8],
        action: <PS::Policy as Policy>::Action<'_>,
        sink: &mut impl Sink<PS::Effect>,
    ) -> Result<GraphId, ClientError> {
        let seal_ctx = self.seal_ctx.as_ref().ok_or(ClientError::NotAnAuthor)?;
        let policy_id = self.policy_store.add_policy(policy_data)?;
        let policy = self.policy_store.get_policy(policy_id)?;

        let mut perspective = self.provider.new_perspective(policy_id);
        sink.begin();
        policy
            .call_action(
                action,
                &mut perspective,
                sink,
                seal_ctx,
                FlavorCtx::Init {
                    policy: policy_data,
                },
            )
            .inspect_err(|_| sink.rollback())?;
        sink.commit();

        let (graph_id, _) = self.provider.new_storage(perspective)?;

        Ok(graph_id)
    }

    /// Remove a graph (AKA Team). The graph commands will be removed from storage.
    pub fn remove_graph(&mut self, graph_id: GraphId) -> Result<(), ClientError> {
        self.provider.remove_storage(graph_id)?;

        Ok(())
    }

    /// Commit the [`Transaction`] to storage, after merging all temporary heads.
    ///
    /// `make_spill` is called whenever an internal braid or convergence map
    /// needs byte-addressable overflow storage. It is typically
    /// `|| LibcSpill::new(&dir)` for production callers or `MemSpill::new`
    /// for tests.
    ///
    /// Returns whether any new commands were added.
    pub fn commit<F, MS>(
        &mut self,
        trx: Transaction<SP, PS>,
        sink: &mut impl Sink<PS::Effect>,
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: MS,
    ) -> Result<bool, ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        trx.commit::<F, MS>(
            &mut self.provider,
            &mut self.policy_store,
            sink,
            buffers,
            &make_spill,
        )
    }

    /// Add commands to the transaction, writing the results to
    /// `sink`.
    ///
    /// `make_spill` is called whenever an internal braid or convergence map
    /// needs byte-addressable overflow storage. See [`Self::commit`].
    ///
    /// Returns the number of commands that were added.
    pub fn add_commands<F, MS>(
        &mut self,
        trx: &mut Transaction<SP, PS>,
        sink: &mut impl Sink<PS::Effect>,
        commands: &[impl Command],
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: MS,
    ) -> Result<usize, ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        trx.add_commands::<F, MS>(
            commands,
            &mut self.provider,
            &mut self.policy_store,
            sink,
            buffers,
            &make_spill,
        )
    }

    /// Record in `request_heads` that the peer holds `addrs`. Addresses not
    /// committed here are ignored.
    pub fn update_heads<I>(
        &mut self,
        graph_id: GraphId,
        addrs: I,
        request_heads: &mut PeerCache,
        buffer: &mut TraversalBuffer,
        rng: impl Csprng,
    ) -> Result<(), ClientError>
    where
        I: IntoIterator<Item = Address>,
        I::IntoIter: DoubleEndedIterator,
    {
        let storage = self.provider.get_storage(graph_id)?;

        // Commands in sync messages are always ancestor-first (lower max_cut to higher max_cut).
        // Reverse the iterator to process highest max_cut first, which allows us to skip ancestors
        // since if a command is an ancestor of one we've already added, we don't need to add it.
        for address in addrs.into_iter().rev() {
            request_heads.add_command(storage, address, buffer, &rng)?;
        }

        Ok(())
    }

    /// Returns the address of the head of the graph.
    pub fn head_address(&mut self, graph_id: GraphId) -> Result<Address, ClientError> {
        let storage = self.provider.get_storage(graph_id)?;
        let address = storage.get_head_address()?;
        Ok(address)
    }

    /// Returns the address to advertise in a sync hello notification.
    ///
    /// A single-head graph advertises its head. A multi-head graph advertises
    /// the deterministic merge its head set would collapse to, computed
    /// without writing anything to storage: a peer holding the same head set
    /// computes the same address, and a peer that already collapsed these
    /// heads (by committing a command on top) has this exact command in its
    /// graph. See [`Self::should_sync_on_hello`] for the receiving side.
    pub fn hello_head(&mut self, graph_id: GraphId) -> Result<Address, ClientError> {
        let storage = &*self.provider.get_storage(graph_id)?;
        let heads = storage.get_heads()?;
        transaction::synthetic_head::<PS::Policy>(heads)
    }

    /// Returns whether a hello notification advertising `head` warrants
    /// syncing from that peer.
    ///
    /// No sync is needed if the advertised address matches this graph's own
    /// [`Self::hello_head`] (both sides hold the same head set) or if the
    /// command is already in the graph (this side is ahead). A peer that has
    /// extended one of our heads advertises an address that fails both
    /// checks, costing one sync that transfers nothing; that false positive
    /// is accepted. A missing graph always warrants a sync.
    pub fn should_sync_on_hello(
        &mut self,
        graph_id: GraphId,
        head: Address,
        buffer: &mut TraversalBuffer,
    ) -> Result<bool, ClientError> {
        match self.provider.get_storage(graph_id) {
            Err(StorageError::NoSuchStorage) => return Ok(true),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        if self.hello_head(graph_id)? == head {
            return Ok(false);
        }
        let storage = self.provider.get_storage(graph_id)?;
        Ok(storage.get_location(head, buffer)?.is_none())
    }

    /// Performs an `action`, writing the results to `sink`.
    ///
    /// `make_spill` is called whenever collapsing a multi-head graph needs
    /// byte-addressable overflow storage for an internal braid. See
    /// [`Self::commit`].
    pub fn action<F, MS>(
        &mut self,
        graph_id: GraphId,
        sink: &mut impl Sink<PS::Effect>,
        action: <PS::Policy as Policy>::Action<'_>,
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: MS,
    ) -> Result<(), ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        self.inner_action(
            graph_id,
            sink,
            action,
            FlavorCtx::Basic,
            buffers,
            make_spill,
        )
    }

    /// Performs a finalize `action`, writing the results to `sink`.
    ///
    /// `make_spill` is called whenever collapsing a multi-head graph needs
    /// byte-addressable overflow storage for an internal braid. See
    /// [`Self::commit`].
    pub fn finalize<F, MS>(
        &mut self,
        graph_id: GraphId,
        sink: &mut impl Sink<PS::Effect>,
        action: <PS::Policy as Policy>::Action<'_>,
        policy_data: &[u8],
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: MS,
    ) -> Result<(), ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        self.inner_action(
            graph_id,
            sink,
            action,
            FlavorCtx::Finalize {
                policy: policy_data,
            },
            buffers,
            make_spill,
        )
    }

    fn inner_action<F, MS>(
        &mut self,
        graph_id: GraphId,
        sink: &mut impl Sink<PS::Effect>,
        action: <PS::Policy as Policy>::Action<'_>,
        flavor_ctx: FlavorCtx,
        buffers: &mut RuntimeBuffers<SP::Segment>,
        make_spill: MS,
    ) -> Result<(), ClientError>
    where
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let seal_ctx = self.seal_ctx.as_ref().ok_or(ClientError::NotAnAuthor)?;

        let storage = self.provider.get_storage(graph_id)?;

        // A new command needs a single parent: collapse the head set, which may
        // run a braid (hence the buffers and spill).
        let heads = storage.get_heads()?.clone();
        let head = transaction::collapse_heads::<_, PS, F, _>(
            storage,
            &mut self.policy_store,
            heads,
            buffers,
            &make_spill,
        )?;

        let mut perspective = storage.get_linear_perspective(head)?;

        let policy_id = perspective.policy();
        let policy = self.policy_store.get_policy(policy_id)?;

        // No need to checkpoint the perspective since it is only for this action.
        // Must checkpoint once we add action transactions.

        sink.begin();
        match policy.call_action(action, &mut perspective, sink, seal_ctx, flavor_ctx) {
            Ok(()) => {
                let next_policy_id = if let FlavorCtx::Finalize { policy } = flavor_ctx {
                    let policy_id = self.policy_store.add_policy(policy)?;
                    Some(policy_id)
                } else {
                    None
                };
                let segment = storage.write(perspective, next_policy_id)?;
                let new_head = LocatedAddress {
                    id: segment.head_id(),
                    segment: segment.index(),
                    max_cut: segment.longest_max_cut()?,
                };
                let fact_cache = segment.facts()?;
                storage.commit_heads(HeadSet::single(new_head), fact_cache)?;
                sink.commit();
                Ok(())
            }
            Err(e) => {
                sink.rollback();
                Err(e.into())
            }
        }
    }
}

impl<PS, SP> ClientState<PS, SP>
where
    PS: PolicyStore,
    SP: StorageProvider,
{
    /// Create a new [`Transaction`], used to receive [`Command`]s when syncing.
    pub fn transaction(&mut self, graph_id: GraphId) -> Transaction<SP, PS> {
        Transaction::new(graph_id)
    }

    /// Create an ephemeral [`Session`] associated with this client.
    pub fn session(&mut self, graph_id: GraphId) -> Result<Session<SP, PS>, ClientError> {
        Session::new(&mut self.provider, graph_id)
    }

    /// Checks if a command with the given address exists in the specified graph.
    ///
    /// Returns `true` if the command exists, `false` if it doesn't exist or the graph doesn't exist.
    /// This method is used to determine if we need to sync when a hello message is received.
    pub fn command_exists(
        &mut self,
        graph_id: GraphId,
        address: Address,
        buffer: &mut TraversalBuffer,
    ) -> bool {
        let Ok(storage) = self.provider.get_storage(graph_id) else {
            // Graph doesn't exist
            return false;
        };
        storage
            .get_location(address, buffer)
            .unwrap_or(None)
            .is_some()
    }
}
