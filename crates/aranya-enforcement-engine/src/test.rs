#![cfg(test)]

use std::{thread::sleep, time::Duration};

use crate::{
    data::{CaveatFailure::ConditionFailed, OperationId, ResourceId, Value},
    engine::{EnforcementEngine, EnforcementEngineError, ShmData},
    fake::{FakePolicyEngine, FakePolicyError, FakeResources, FakeShm},
};

const TEST_APPLICATION_ID: &[u8] = b"foo.application.id";

fn fake_setup() -> (FakeShm<ShmData>, FakePolicyEngine, FakeResources) {
    let shm = FakeShm::new();
    let policy_engine = FakePolicyEngine::new(&shm);
    let resources = FakeResources::new();
    (shm, policy_engine, resources)
}

#[test]
fn test_access() {
    // Create SHM, fake policy engine, and fake resource
    let (shm, policy_engine, resources) = fake_setup();

    // Set up an enforcement engine and application
    let mut engine = EnforcementEngine::new(&shm, policy_engine, resources);
    let instance_id = engine.register_application_instance(TEST_APPLICATION_ID);

    // The application asks for a capability
    let resource_id = ResourceId::from(0);
    let operation_id = OperationId::from(0);
    let capability = engine
        .request_capability(instance_id, resource_id, operation_id)
        .expect("Granted");

    // The application tries to use that capability. This call should fail due to the parameter
    // failing the caveat (see `src/fake/policy_engine.rs:101` for the fake caveat definitions).
    let err = engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![Value::Integer(0)],
            capability_id: capability.id,
            instance_id,
        })
        .unwrap_err();
    assert!(matches!(
        err,
        EnforcementEngineError::CaveatFailed(0, ConditionFailed)
    ));

    // The application tries to use that capability. This call should succeed.
    let v = engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![Value::Integer(1)],
            capability_id: capability.id,
            instance_id,
        })
        .unwrap();
    assert!(matches!(v, Value::Integer(42)));
}

#[test]
fn test_bad_request() {
    // Create SHM, fake policy engine, and fake resource
    let (shm, policy_engine, resources) = fake_setup();

    // Set up an enforcement engine and application
    let mut engine = EnforcementEngine::new(&shm, policy_engine, resources);
    let instance_id = engine.register_application_instance(TEST_APPLICATION_ID);

    // Request a capability for an invalid resource
    let resource_id = ResourceId::new(100);
    let operation_id = OperationId::new(0);
    let err = engine
        .request_capability(instance_id, resource_id, operation_id)
        .unwrap_err();
    assert!(matches!(
        err,
        EnforcementEngineError::PolicyEngine(FakePolicyError::CapRequestRejected)
    ));

    // Request a capability for an invalid operation
    let resource_id = ResourceId::new(0);
    let operation_id = OperationId::new(1);
    let err = engine
        .request_capability(instance_id, resource_id, operation_id)
        .unwrap_err();
    assert!(matches!(
        err,
        EnforcementEngineError::PolicyEngine(FakePolicyError::CapRequestRejected)
    ));
}

#[test]
fn test_token_bucket() {
    let (shm, policy_engine, resources) = fake_setup();

    let mut engine = EnforcementEngine::new(&shm, policy_engine, resources);
    let instance_id = engine.register_application_instance(TEST_APPLICATION_ID);

    let resource_id = ResourceId::from(1);
    let operation_id = OperationId::from(0);
    let capability = engine
        .request_capability(instance_id, resource_id, operation_id)
        .expect("Granted");

    // The application tries to use that capability. This call should succeed
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![],
            capability_id: capability.id,
            instance_id,
        })
        .expect("call failed");

    // This second call should also succeed
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![],
            capability_id: capability.id,
            instance_id,
        })
        .expect("call failed");

    // This third call should fail because we have exhausted the token bucket
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![],
            capability_id: capability.id,
            instance_id,
        })
        .expect_err("call succeeded");

    // If we wait a couple milliseconds, the token bucket should refill and this call will succeed
    sleep(Duration::from_millis(2));
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![],
            capability_id: capability.id,
            instance_id,
        })
        .expect("call failed");
}

#[test]
fn test_epoch() {
    // Create SHM, fake policy engine, and fake resource
    let (shm, policy_engine, resources) = fake_setup();

    // Set up an enforcement engine and application
    let mut engine = EnforcementEngine::new(&shm, policy_engine, resources);
    let instance_id = engine.register_application_instance(TEST_APPLICATION_ID);

    // The application asks for a capability
    let resource_id = ResourceId::from(0);
    let operation_id = OperationId::from(0);
    let capability = engine
        .request_capability(instance_id, resource_id, operation_id)
        .expect("Granted");

    // The application tries to use that capability. This call should succeed.
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![Value::Integer(1)],
            capability_id: capability.id,
            instance_id,
        })
        .expect("call should succeed");

    // Increment the epoch
    shm.shm_write(|shm| {
        let epoch_id = *shm.epochs.first_entry().expect("no epochs").key();
        shm.increment_epoch(epoch_id).expect("could not increment epoch");
        Ok(())
    })
    .expect("could not mutate shm");

    // The application tries to use that capability. The same call should fail now.
    engine
        .access(&crate::data::Access {
            resource_id,
            operation_id,
            parameters: vec![Value::Integer(1)],
            capability_id: capability.id,
            instance_id,
        })
        .expect_err("call should fail");
}
