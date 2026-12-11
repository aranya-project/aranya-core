use std::vec::Vec;

use rand::Rng;

use super::{
    caveat::Caveat,
    id::{CapabilityId, EpochId, OperationId, ResourceId},
};

#[derive(Debug, thiserror::Error)]
pub enum CapabilityError {
    /// The caveat cannot be added because it already exists
    #[error("Caveat Exists")]
    CaveatExists,
    /// The caveat cannot be removed because it does not exist
    #[error("Caveat Not Found")]
    CaveatNotFound,
}

#[derive(Debug, Clone)]
pub struct Capability {
    pub id: CapabilityId,
    pub application_id: Vec<u8>,
    pub resource_id: ResourceId,
    pub operation_id: OperationId,
    pub epoch: Epoch,
    pub caveats: Vec<Caveat>,
}

impl Capability {
    pub fn new<R: Rng>(
        application_id: Vec<u8>,
        resource_id: ResourceId,
        operation_id: OperationId,
        epoch: Epoch,
        rng: &mut R,
    ) -> Capability {
        Capability {
            id: CapabilityId::new_random(rng),
            application_id,
            resource_id,
            operation_id,
            epoch,
            caveats: Vec::new(),
        }
    }

    pub fn add_caveat(&mut self, caveat: Caveat) -> Result<(), CapabilityError> {
        if self
            .caveats
            .iter()
            .any(|c| c.argument_number == caveat.argument_number)
        {
            return Err(CapabilityError::CaveatExists);
        }

        self.caveats.push(caveat);
        self.caveats.sort_by_cached_key(|c| c.argument_number);
        Ok(())
    }

    pub fn remove_caveat(&mut self, argument_number: u8) -> Result<Caveat, CapabilityError> {
        let idx = self
            .caveats
            .binary_search_by(|c| c.argument_number.cmp(&argument_number))
            .map_err(|_| CapabilityError::CaveatNotFound)?;
        Ok(self.caveats.remove(idx))
    }
}

#[derive(Debug, Clone)]
pub struct Epoch {
    pub id: EpochId,
    pub value: u64,
}

impl Epoch {
    pub fn new_random<R: Rng>(rng: &mut R) -> Epoch {
        Epoch {
            id: EpochId::new_random(rng),
            value: 0,
        }
    }
}
