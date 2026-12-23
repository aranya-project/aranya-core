use crate::data::{Capability, OperationId, ResourceId, Value};

/// Interface to a shared memory store
pub trait ShmInterface<T> {
    /// An error produced by the interface
    type Error;

    /// Read shared memory through an accessor function
    fn read<F, V>(&self, accessor: F) -> Result<V, Self::Error>
    where
        F: FnOnce(&T) -> V;

    /// Write shared memory through an accessor function
    fn write<F>(&self, accessor: F) -> Result<(), Self::Error>
    where
        F: FnOnce(&mut T) -> Result<(), Self::Error>;
}

/// Interface to a policy engine
pub trait PolicyInterface {
    /// An error produced by the interface
    type Error;

    /// Request a capability from the Policy Engine. The capability should be stored in SHM and
    /// returned to the caller.
    fn capability_request(
        &mut self,
        application_id: &[u8],
        resource_id: ResourceId,
        operation_id: OperationId,
    ) -> Result<Capability, Self::Error>;
}

/// Interface to resources
pub trait ResourceInterface {
    /// An error produced by the interface
    type Error;

    /// Access a resource
    fn access(
        &mut self,
        resource_id: ResourceId,
        operation_id: OperationId,
        parameters: &[Value],
    ) -> Result<Value, Self::Error>;
}
