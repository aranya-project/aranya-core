use std::vec::Vec;

use rand::Rng;

use super::{
    caveat::Caveat,
    id::{CapabilityId, EpochId, OperationId, ResourceId},
};

/// An error that can occur when manipulating a [`Capability`]
#[derive(Debug, thiserror::Error)]
pub enum CapabilityError {
    /// The caveat cannot be added because it already exists
    #[error("Caveat Exists")]
    CaveatExists,
    /// The caveat cannot be removed because it does not exist
    #[error("Caveat Not Found")]
    CaveatNotFound,
}

/// A capability. Describes an allowed access for a specific application to a specific resource and
/// operation, subject to [`Caveat`]s.
#[derive(Debug, Clone)]
pub struct Capability {
    /// The ID of this capability
    pub id: CapabilityId,
    /// The application ID of the allowed application
    pub application_id: Vec<u8>,
    /// The resource ID the application is allowed to access
    pub resource_id: ResourceId,
    /// The operation that is allowed on the resource
    pub operation_id: OperationId,
    /// The [`Epoch`] of this capability
    pub epoch: Epoch,
    /// The caveats that apply to this capability. Caveats are sorted by parameter number.
    pub caveats: Vec<Caveat>,
}

impl Capability {
    /// Create a new capability with a random capability ID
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

    /// Add a [`Caveat`] to this capability. If a capability with the same parameter number already
    /// exists, this fails with [`CapabilityError::CaveatExists`].
    pub fn add_caveat(&mut self, caveat: Caveat) -> Result<(), CapabilityError> {
        if self
            .caveats
            .iter()
            .any(|c| c.parameter_number == caveat.parameter_number)
        {
            return Err(CapabilityError::CaveatExists);
        }

        self.caveats.push(caveat);
        self.caveats.sort_by_cached_key(|c| c.parameter_number);
        Ok(())
    }

    /// Removes a [`Caveat`] for the given parameter number. If no caveat exists for this parameter
    /// number, this fails with [`CapabilityError::CaveatNotFound`].
    pub fn remove_caveat(&mut self, parameter_number: u8) -> Result<Caveat, CapabilityError> {
        let idx = self
            .caveats
            .binary_search_by(|c| c.parameter_number.cmp(&parameter_number))
            .map_err(|_| CapabilityError::CaveatNotFound)?;
        Ok(self.caveats.remove(idx))
    }
}

/// An epoch ID and its value. Updating an epoch's value invalidates any capabilities created under
/// that epoch.
#[derive(Debug, Clone)]
pub struct Epoch {
    /// The ID of the epoch
    pub id: EpochId,
    /// The value of the epoch
    pub value: u64,
}

impl Epoch {
    /// Creates an epoch with a random ID.
    pub fn new_random<R: Rng>(rng: &mut R) -> Epoch {
        Epoch {
            id: EpochId::new_random(rng),
            value: 0,
        }
    }

    /// Increments an epoch, invalidating all capabilities created with the same epoch ID.
    pub fn increment(&mut self) {
        self.value
            .checked_add(1)
            .expect("Should not overflow within the age of the universe");
    }
}
