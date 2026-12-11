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
const OPERATION_ZERO: OperationId = OperationId::new(0);

#[derive(Debug, thiserror::Error)]
pub enum FakePolicyError {
    #[error("Capability Request Rejected")]
    CapRequestRejected,
    #[error("SHM")]
    Shm(#[from] FakeShmError),
    #[error("Capability")]
    Capability(#[from] CapabilityError),
    #[error("Bug")]
    Bug,
}

pub struct FakePolicyEngine {
    shm: FakeShm<ShmData>,
    current_epoch: EpochId,
    rng: ThreadRng,
}

impl FakePolicyEngine {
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
        if resource_id != RESOURCE_ZERO || operation_id != OPERATION_ZERO {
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
        cap.add_caveat(Caveat {
            argument_number: 0,
            operation: CaveatOperation::BitwiseAnd(1),
        })?;

        self.shm.write(|shm| {
            shm.capabilities.push(cap.clone());
            Ok(())
        })?;

        Ok(cap)
    }
}
