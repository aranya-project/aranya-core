use rand::rngs::ThreadRng;

use crate::{
    data::{
        Capability, CapabilityError, Caveat, CaveatOperation, Epoch, EpochId, OperationId,
        ResourceId,
    },
    engine::ShmData,
    fake::{FakeShm, FakeShmError},
    interface::{PolicyInterface, ShmInterface as _},
};

const RESOURCE_ZERO: ResourceId = ResourceId::new(0);
const RESOURCE_ONE: ResourceId = ResourceId::new(1);
const OPERATION_ZERO: OperationId = OperationId::new(0);

/// Errors produced by [`FakePolicyEngine`].
#[derive(Debug, thiserror::Error)]
pub enum FakePolicyError {
    /// The capability request was rejected according to policy
    #[error("Capability Request Rejected")]
    CapRequestRejected,
    /// An error was encountered accessing shared memory
    #[error("SHM")]
    Shm(#[from] FakeShmError),
    /// An error was encountered manipulating a capability
    #[error("Capability")]
    Capability(#[from] CapabilityError),
    /// An improbable error has occurred
    #[error("Bug")]
    Bug,
}

/// A faked policy engine for testing purposes
pub struct FakePolicyEngine {
    /// A reference to the [`FakeShm`]
    shm: FakeShm<ShmData>,
    /// The current policy epoch ID
    current_epoch: EpochId,
    /// A local random number generator reference
    rng: ThreadRng,
}

impl FakePolicyEngine {
    /// Create a new policy engine with a reference to the SHM data
    pub fn new(shm: &FakeShm<ShmData>) -> Self {
        let mut rng = rand::rng();
        // Create a new, random epoch
        let epoch = Epoch::new_random(&mut rng);
        shm.write(|shm| {
            shm.add_epoch(&epoch);
            Ok(())
        })
        .expect("Could not write SHM");

        Self {
            shm: shm.clone(),
            current_epoch: epoch.id,
            rng,
        }
    }
}

impl PolicyInterface for FakePolicyEngine {
    type Error = FakePolicyError;

    fn capability_request(
        &mut self,
        application_id: &[u8],
        resource_id: ResourceId,
        operation_id: OperationId,
    ) -> Result<Capability, FakePolicyError> {
        let Some(epoch_value) = self
            .shm
            .read(|shm| shm.epochs.get(&self.current_epoch).copied())?
        else {
            return Err(FakePolicyError::Bug);
        };

        // Only allow requests for resource 0, operation 0
        if !(resource_id == RESOURCE_ZERO || resource_id == RESOURCE_ONE)
            || operation_id != OPERATION_ZERO
        {
            return Err(FakePolicyError::CapRequestRejected);
        }

        let epoch = Epoch {
            id: self.current_epoch,
            value: epoch_value,
        };

        let mut cap = Capability::new(
            application_id.to_vec(),
            resource_id,
            operation_id,
            epoch,
            &mut self.rng,
        );

        // Faked caveat
        let caveat = match resource_id.into() {
            0 => Caveat {
                parameter_number: 0,
                operation: CaveatOperation::BitwiseAnd(1),
            },
            1 => Caveat {
                parameter_number: 0,
                operation: CaveatOperation::TokenBucket(1000, 2000),
            },
            _ => panic!("Only valid for resources 0 and 1"),
        };
        cap.add_caveat(caveat)?;

        self.shm.write(|shm| {
            shm.capabilities.push(cap.clone());
            Ok(())
        })?;

        Ok(cap)
    }
}
