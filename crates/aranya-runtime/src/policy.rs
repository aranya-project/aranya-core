//! Interfaces for an application to begin a runtime.
//!
//! A [`PolicyStore`] stores policies for an application. A [`Policy`] is required
//! to process [`Command`]s and defines how the runtime's graph is constructed.

pub mod store;

use core::cmp::Ordering;

pub use aranya_crypto::PolicyId;
use buggy::Bug;

pub use self::store::ByteStore;
use crate::{
    Address, InvalidMerge,
    command::{CmdId, Command, Priority},
    storage::{FactPerspective, Perspective},
};

/// An error returned by a runtime policy store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyStoreError {
    #[error("invalid policy")]
    InvalidPolicy,
    #[error("unsupported policy")]
    UnsupportedPolicy,
    #[error("unknown policy")]
    UnknownPolicy,
    #[error("IO error")]
    Io,
    #[error(transparent)]
    Bug(#[from] Bug),
}

/// An error returned by a runtime policy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    #[error("read error")]
    Read,
    #[error("write error")]
    Write,
    #[error("operation was rejected by the policy")]
    Rejected,
    #[error("panic")]
    Panic,
    #[error("internal error")]
    InternalError,
    #[error(transparent)]
    Bug(#[from] Bug),
}

impl From<core::convert::Infallible> for PolicyError {
    fn from(error: core::convert::Infallible) -> Self {
        match error {}
    }
}

/// The [`PolicyStore`] manages storing and retrieving [`Policy`].
pub trait PolicyStore {
    type Policy: Policy<Effect = Self::Effect>;

    type Effect;

    /// Add a policy to this runtime.
    ///
    /// # Arguments
    ///
    /// * `policy` - Byte slice that holds a policy.
    fn add_policy(&mut self, policy: &[u8]) -> Result<PolicyId, PolicyStoreError>;

    /// Get a policy from this runtime.
    ///
    /// # Arguments
    ///
    /// * `policy` - Byte slice representing a [`PolicyId`].
    fn get_policy(&mut self, id: PolicyId) -> Result<Self::Policy, PolicyStoreError>;

    /// Load a policy which is not yet trusted, without adding it to the store.
    ///
    /// This is used to evaluate a received init command, which brings its own
    /// policy. [`add_policy`][Self::add_policy] is called with the same bytes
    /// once the command has been accepted, and must return the same ID.
    ///
    /// The default implementation adds the policy straight away. Stores which
    /// persist or cache policies should override it so that a rejected command
    /// leaves nothing behind.
    ///
    /// # Arguments
    ///
    /// * `policy` - Byte slice that holds a policy.
    fn load_untrusted_policy(
        &mut self,
        policy: &[u8],
    ) -> Result<(PolicyId, Self::Policy), PolicyStoreError> {
        let id = self.add_policy(policy)?;
        let policy = self.get_policy(id)?;
        Ok((id, policy))
    }
}

/// The [`Sink`] transactionally consumes effects from evaluating [`Policy`].
pub trait Sink<Eff> {
    fn begin(&mut self);
    fn consume(&mut self, effect: Eff);
    fn rollback(&mut self);
    fn commit(&mut self);
}

pub struct NullSink;

impl<Eff> Sink<Eff> for NullSink {
    fn begin(&mut self) {}

    fn consume(&mut self, _effect: Eff) {}

    fn rollback(&mut self) {}

    fn commit(&mut self) {}
}

/// The IDs to a merge command in sorted order.
pub struct MergeIds {
    // left < right
    left: Address,
    right: Address,
}

impl MergeIds {
    /// Create [`MergeIds`] by ordering two [`Address`]s and ensuring they are different.
    pub fn new(a: Address, b: Address) -> Option<Self> {
        match a.id.cmp(&b.id) {
            Ordering::Less => Some(Self { left: a, right: b }),
            Ordering::Equal => None,
            Ordering::Greater => Some(Self { left: b, right: a }),
        }
    }

    /// Create [`MergeIds`] from two [`Address`]s which must already be ordered.
    pub fn from_ordered(left: Address, right: Address) -> Result<Self, InvalidMerge> {
        match left.id.cmp(&right.id) {
            Ordering::Less => Ok(Self { left, right }),
            Ordering::Equal => Err(InvalidMerge::EqualParents),
            Ordering::Greater => Err(InvalidMerge::UnorderedParents),
        }
    }
}

impl From<MergeIds> for (CmdId, CmdId) {
    /// Convert [`MergeIds`] into an ordered pair of [`CmdId`]s.
    fn from(value: MergeIds) -> Self {
        (value.left.id, value.right.id)
    }
}

impl From<MergeIds> for (Address, Address) {
    /// Convert [`MergeIds`] into an ordered pair of [`Address`]s.
    fn from(value: MergeIds) -> Self {
        (value.left, value.right)
    }
}

/// [`Policy`] evaluates actions and [`Command`]s on the graph, emitting effects
/// as a result.
pub trait Policy {
    type Action<'a>;
    type SealCtx;
    type Effect;
    type Command<'a>: Command;

    /// Evaluate a command at the given perspective. If the command is accepted, effects may
    /// be emitted to the sink and facts may be written to the perspective. Returns an error
    /// for a rejected command.
    ///
    /// On success, returns the command's [`Priority`], derived from the
    /// command's body. The runtime persists this value and uses it as the
    /// braid strand-ordering key, so it must be a pure function of the
    /// command data: every peer evaluating the same command must derive the
    /// same priority.
    fn call_rule(
        &self,
        command: &impl Command,
        facts: &mut impl FactPerspective,
        sink: &mut impl Sink<Self::Effect>,
        placement: CommandPlacement,
    ) -> Result<Priority, PolicyError>;

    /// Process an action checking each published command against the policy and emitting
    /// effects to the sink. All published commands are handled transactionally where if any
    /// published command is rejected no commands are added to the storage.
    fn call_action(
        &self,
        action: Self::Action<'_>,
        facts: &mut impl Perspective,
        sink: &mut impl Sink<Self::Effect>,
        seal_ctx: &Self::SealCtx,
        flavor_ctx: FlavorCtx<'_>,
    ) -> Result<(), PolicyError>;

    /// Produces a merge message serialized to target. The `struct` representing the
    /// Command is returned.
    fn merge<'a>(target: &'a mut [u8], ids: MergeIds) -> Result<Self::Command<'a>, PolicyError>;

    /// Whether to bypass merge ID validation for testing purposes.
    ///
    /// This is useful when manually constructing graphs with simple IDs.
    #[cfg(feature = "testing")]
    const BYPASS_MERGE_VALIDATION_FOR_TESTING: bool = false;
}

#[derive(Copy, Clone, Debug)]
/// Describes the placement when evaluating a command.
pub enum CommandPlacement {
    /// The command is being evaluated in its original location in the graph.
    OnGraphAtOrigin,
    /// The command is being evaluated during a braid of the graph.
    OnGraphInBraid,
    /// The command is being evaluated off-graph in an ephemeral session.
    OffGraph,
}

/// Associated data for an action of a certain flavor.
#[derive(Debug)]
pub enum FlavorCtx<'a> {
    Init { policy: &'a [u8] },
    Basic,
    Ephemeral,
}

mod impls {
    use alloc::{boxed::Box, sync::Arc};

    use super::{
        CommandPlacement, Policy, PolicyError, PolicyId, PolicyStore, PolicyStoreError, Sink,
    };
    use crate::{Command, FactPerspective, Priority};

    impl<PS: PolicyStore> PolicyStore for &mut PS {
        type Policy = PS::Policy;
        type Effect = PS::Effect;

        fn add_policy(&mut self, policy: &[u8]) -> Result<PolicyId, PolicyStoreError> {
            PS::add_policy(self, policy)
        }

        fn get_policy(&mut self, id: PolicyId) -> Result<Self::Policy, PolicyStoreError> {
            PS::get_policy(self, id)
        }

        fn load_untrusted_policy(
            &mut self,
            policy: &[u8],
        ) -> Result<(PolicyId, Self::Policy), PolicyStoreError> {
            PS::load_untrusted_policy(self, policy)
        }
    }

    impl<PS: PolicyStore> PolicyStore for Box<PS> {
        type Policy = PS::Policy;
        type Effect = PS::Effect;

        fn add_policy(&mut self, policy: &[u8]) -> Result<PolicyId, PolicyStoreError> {
            PS::add_policy(self, policy)
        }

        fn get_policy(&mut self, id: PolicyId) -> Result<Self::Policy, PolicyStoreError> {
            PS::get_policy(self, id)
        }

        fn load_untrusted_policy(
            &mut self,
            policy: &[u8],
        ) -> Result<(PolicyId, Self::Policy), PolicyStoreError> {
            PS::load_untrusted_policy(self, policy)
        }
    }

    impl<P: Policy> Policy for Arc<P> {
        type Action<'a> = P::Action<'a>;
        type SealCtx = P::SealCtx;
        type Effect = P::Effect;
        type Command<'a> = P::Command<'a>;

        fn call_rule(
            &self,
            command: &impl Command,
            facts: &mut impl FactPerspective,
            sink: &mut impl Sink<Self::Effect>,
            placement: CommandPlacement,
        ) -> Result<Priority, PolicyError> {
            P::call_rule(self, command, facts, sink, placement)
        }

        fn call_action(
            &self,
            action: Self::Action<'_>,
            facts: &mut impl crate::Perspective,
            sink: &mut impl Sink<Self::Effect>,
            seal_ctx: &Self::SealCtx,
            flavor_ctx: super::FlavorCtx<'_>,
        ) -> Result<(), PolicyError> {
            P::call_action(self, action, facts, sink, seal_ctx, flavor_ctx)
        }

        fn merge<'a>(
            target: &'a mut [u8],
            ids: super::MergeIds,
        ) -> Result<Self::Command<'a>, PolicyError> {
            P::merge(target, ids)
        }
    }

    impl<S: Sink<Eff>, Eff> Sink<Eff> for &mut S {
        fn begin(&mut self) {
            S::begin(self);
        }

        fn consume(&mut self, effect: Eff) {
            S::consume(self, effect);
        }

        fn rollback(&mut self) {
            S::rollback(self);
        }

        fn commit(&mut self) {
            S::commit(self);
        }
    }

    impl<S: Sink<Eff>, Eff> Sink<Eff> for Box<S> {
        fn begin(&mut self) {
            S::begin(self);
        }

        fn consume(&mut self, effect: Eff) {
            S::consume(self, effect);
        }

        fn rollback(&mut self) {
            S::rollback(self);
        }

        fn commit(&mut self) {
            S::commit(self);
        }
    }
}
