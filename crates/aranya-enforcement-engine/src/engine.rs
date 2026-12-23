use std::collections::BTreeMap;

use rand::rngs::ThreadRng;

use crate::{
    data::{
        Access, Capability, CapabilityError, CapabilityId, CaveatFailure, Epoch, EpochId,
        InstanceId, OperationId, ResourceId, TokenBucketState, Value,
    },
    fake::{FakePolicyError, FakeResourceError, FakeShmError},
    interface::{PolicyInterface, ResourceInterface, ShmInterface},
};

/// Data stored inside the SHM. Shared by both the policy engine and enforcement engines.
#[derive(Debug, Default)]
pub struct ShmData {
    /// A list of capabilities granted to applications
    pub capabilities: Vec<Capability>,
    /// The currently valid epochs
    pub epochs: BTreeMap<EpochId, u64>,
}

impl ShmData {
    /// Add an epoch to the list of currently valid epochs. Overwrites any existing epoch with the
    /// same ID. Returns `true` if the epoch already existed; `false` otherwise.
    pub fn add_epoch(&mut self, epoch: &Epoch) -> bool {
        self.epochs.insert(epoch.id, epoch.value).is_some()
    }

    /// Remove an epoch by its ID. Returns `true` if the epoch existed; false otherwise.
    pub fn remove_epoch(&mut self, epoch_id: EpochId) -> bool {
        self.epochs.remove(&epoch_id).is_some()
    }

    /// Increment an epoch by its ID. Returns an `Err(EnforcementEngineError)` if the epoch does
    /// not exist.
    pub fn increment_epoch(&mut self, epoch_id: EpochId) -> Result<(), EnforcementEngineError> {
        let value = self.epochs.get_mut(&epoch_id).ok_or(EnforcementEngineError::EpochNotFound)?;
        *value += 1;
        Ok(())
    }
}

/// Information stored in the [`EnforcementEngine`] keyed on the application's [`InstanceId`].
pub struct ApplicationInfo {
    /// The application's ID
    application_id: Vec<u8>,
}

/// Errors produced by the [`EnforcementEngine`].
#[derive(Debug, thiserror::Error)]
pub enum EnforcementEngineError {
    /// The instance ID does not match a running application
    #[error("Instance Not Found")]
    ApplicationInstanceNotFound,
    /// The capability was not found
    #[error("Capability Not Found")]
    CapabilityNotFound,
    /// An error manipulating a capability
    #[error("Capability")]
    Capability(#[from] CapabilityError),
    /// Evaluating a caveat failed
    #[error("Caveat Failed on parameter {0}: {1}")]
    CaveatFailed(u8, CaveatFailure),
    /// An epoch was not found
    #[error("Epoch Not Found")]
    EpochNotFound,
    /// The epoch was expired
    #[error("Epoch Expired")]
    EpochExpired,
    /// An error accessing the policy engine
    #[error("Policy Engine")]
    PolicyEngine(#[from] FakePolicyError),
    /// An error accessing shared memory
    #[error("Shared Memory")]
    ShmError(#[from] FakeShmError),
    /// An error accessing resources
    #[error("Resources")]
    Resources(#[from] FakeResourceError),
}

/// The enforcement engine. It controls access through capabilities granted by a policy engine.
pub struct EnforcementEngine<Shm, Pol, Res> {
    shm: Shm,
    policy_engine: Pol,
    resources: Res,
    application_id_map: BTreeMap<InstanceId, ApplicationInfo>,
    /// Token bucket state map, keyed by capability ID and parameter number
    token_bucket_states: BTreeMap<CapabilityId, BTreeMap<usize, TokenBucketState>>,
    rng: ThreadRng,
}

impl<Shm, Pol, Res> EnforcementEngine<Shm, Pol, Res>
where
    Res: ResourceInterface,
{
    /// Create a new enforcement engine with the given shared memory, policy engine, and resource
    /// interfaces.
    pub fn new(shm: Shm, policy_engine: Pol, resources: Res) -> EnforcementEngine<Shm, Pol, Res> {
        EnforcementEngine {
            shm,
            policy_engine,
            resources,
            application_id_map: BTreeMap::new(),
            token_bucket_states: BTreeMap::new(),
            rng: rand::rng(),
        }
    }

    /// Generates an [`InstanceId`] for a given Application ID, inserts the mapping into its
    /// internal map, and returns the new `InstanceId`. Multiple instances for the same application
    /// can be created.
    pub fn register_application_instance(&mut self, application_id: &[u8]) -> InstanceId {
        let new_id = InstanceId::new_random(&mut self.rng);
        self.application_id_map.insert(
            new_id,
            ApplicationInfo {
                application_id: application_id.to_vec(),
            },
        );
        new_id
    }

    /// Removes an [`InstanceId`] to Application ID mapping. Returns `true` if the mapping existed
    /// and false otherwise.
    pub fn unregister_application_instance(&mut self, instance_id: InstanceId) -> bool {
        self.application_id_map.remove(&instance_id).is_some()
    }
}

impl<Shm, Pol, Res> EnforcementEngine<Shm, Pol, Res>
where
    Pol: PolicyInterface,
    EnforcementEngineError: From<Pol::Error>,
{
    /// Requests a capability from the policy engine
    pub fn request_capability(
        &mut self,
        instance_id: InstanceId,
        resource_id: ResourceId,
        operation_id: OperationId,
    ) -> Result<Capability, EnforcementEngineError> {
        let Some(application_info) = self.application_id_map.get(&instance_id) else {
            return Err(EnforcementEngineError::ApplicationInstanceNotFound);
        };

        let cap = self.policy_engine.capability_request(
            &application_info.application_id,
            resource_id,
            operation_id,
        )?;

        Ok(cap)
    }
}

impl<Shm, Pol, Res> EnforcementEngine<Shm, Pol, Res>
where
    Shm: ShmInterface<ShmData>,
    Res: ResourceInterface,
    EnforcementEngineError: From<Shm::Error>,
    EnforcementEngineError: From<Res::Error>,
{
    /// Accesses a resource. The capability granting this access is checked, and access is only
    /// performed if the capability is valid and its caveats pass.
    pub fn access(&mut self, access: &Access) -> Result<Value, EnforcementEngineError> {
        // Retrieve the capability and epoch value from SHM
        let (capability, current_epoch_value) = self.shm.read(|shm| {
            let Some(cap) = shm
                .capabilities
                .iter()
                .find(|c| c.id == access.capability_id)
            else {
                return Err(EnforcementEngineError::CapabilityNotFound);
            };
            let Some(epoch) = shm.epochs.get(&cap.epoch.id) else {
                return Err(EnforcementEngineError::EpochNotFound);
            };
            Ok((cap.clone(), *epoch))
        })??;

        // Ensure that the application ID of the caveat matches that of the access
        let Some(ApplicationInfo { application_id }) =
            self.application_id_map.get(&access.instance_id)
        else {
            return Err(EnforcementEngineError::ApplicationInstanceNotFound);
        };
        if application_id != &capability.application_id {
            return Err(EnforcementEngineError::CapabilityNotFound);
        }

        // Check that the epoch value is current
        if current_epoch_value != capability.epoch.value {
            // Remove epoch here?
            return Err(EnforcementEngineError::EpochExpired);
        }

        for (i, caveat) in capability.caveats.iter().enumerate() {
            let tbs = self.token_bucket_states.entry(capability.id).or_default();
            if let Err(e) = caveat.evaluate(&access.parameters, tbs) {
                return Err(EnforcementEngineError::CaveatFailed(i as u8, e));
            }
        }

        let res =
            self.resources
                .access(access.resource_id, access.operation_id, &access.parameters)?;
        Ok(res)
    }

    /// Clean up stale internal state for capabilities that are no longer valid.
    ///
    /// Stale state is not an operational problem (until you run out of memory), but this should be
    /// called after removing capabilities.
    pub fn clean_state(&mut self) -> Result<(), EnforcementEngineError> {
        let cap_ids: Vec<_> = self
            .shm
            .read(|shm| shm.capabilities.iter().map(|c| c.id).collect())?;

        let ids_to_check: Vec<CapabilityId> = self.token_bucket_states.keys().copied().collect();
        for id in ids_to_check {
            if !cap_ids.contains(&id) {
                self.token_bucket_states.remove(&id);
            }
        }

        Ok(())
    }
}
