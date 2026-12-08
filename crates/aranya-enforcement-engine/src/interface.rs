use crate::data::{Capability, OperationId, ResourceId, Value};

pub trait ShmInterface<T> {
    type Error;

    fn read<F, V>(&self, accessor: F) -> Result<V, Self::Error>
    where
        F: FnOnce(&T) -> V;

    fn write<F>(&self, accessor: F) -> Result<(), Self::Error>
    where
        F: FnOnce(&mut T) -> Result<(), Self::Error>;
}

pub trait PolicyInterface {
    type Error;

    fn capability_request(
        &mut self,
        application_id: &[u8],
        resource_id: ResourceId,
        operation_id: OperationId,
    ) -> Result<Capability, Self::Error>;
}

pub trait ResourceInterface {
    type Error;

    fn access(
        &mut self,
        resource_id: ResourceId,
        operation_id: OperationId,
        parameters: &[Value],
    ) -> Result<Value, Self::Error>;
}
