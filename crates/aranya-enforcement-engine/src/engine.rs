use std::collections::BTreeMap;

use rand::rngs::ThreadRng;

use crate::{
    data::{
        Access, Capability, CapabilityError, CaveatFailure, Epoch, EpochId, InstanceId,
        OperationId, ResourceId, Value,
    },
    fake::{FakePolicyError, FakeResourceError, FakeShmError},
    interface::{PolicyInterface, ResourceInterface, ShmInterface},
};

#[derive(Debug, Default)]
pub struct ShmData {
    pub capabilities: Vec<Capability>,
    pub epochs: BTreeMap<EpochId, u64>,
}

impl ShmData {
    pub fn add_epoch(&mut self, epoch: &Epoch) -> bool {
        self.epochs.insert(epoch.id, epoch.value).is_some()
    }
}

pub struct ApplicationInfo {
    application_id: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum EnforcementEngineError {
    #[error("Instance ID does not match a running application")]
    ApplicationInstanceNotFound,
    #[error("Capability Not Found")]
    CapabilityNotFound,
    #[error("Capability")]
    Capability(#[from] CapabilityError),
    #[error("Caveat Failed on parameter {0}: {1}")]
    CaveatFailed(u8, CaveatFailure),
    #[error("Epoch Not Found")]
    EpochNotFound,
    #[error("Epoch Expired")]
    EpochExpired,
    #[error("Policy Engine")]
    PolicyEngine(#[from] FakePolicyError),
    #[error("Shared Memory")]
    ShmError(#[from] FakeShmError),
    #[error("Resources")]
    Resources(#[from] FakeResourceError),
}

pub struct EnforcementEngine<Shm, Pol, Res> {
    shm: Shm,
    policy_engine: Pol,
    resources: Res,
    application_id_map: BTreeMap<InstanceId, ApplicationInfo>,
    rng: ThreadRng,
}

impl<Shm, Pol, Res> EnforcementEngine<Shm, Pol, Res>
where
    Res: ResourceInterface,
{
    pub fn new(shm: Shm, policy_engine: Pol, resources: Res) -> EnforcementEngine<Shm, Pol, Res> {
        EnforcementEngine {
            shm,
            policy_engine,
            resources,
            application_id_map: BTreeMap::new(),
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
            if let Err(e) = caveat.evaluate(&access.parameters) {
                return Err(EnforcementEngineError::CaveatFailed(i as u8, e));
            }
        }

        let res =
            self.resources
                .access(access.resource_id, access.operation_id, &access.parameters)?;
        Ok(res)
    }
}
