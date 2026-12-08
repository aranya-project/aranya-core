use crate::{
    data::{OperationId, ResourceId, Value},
    interface::ResourceInterface,
};

#[derive(Debug, thiserror::Error)]
pub enum FakeResourceError {
    #[error("Bad Resource")]
    BadResource,
    #[error("Bad Operation")]
    BadOperation,
}

#[derive(Debug)]
pub struct FakeResources {}

impl FakeResources {
    pub fn new() -> FakeResources {
        Self {}
    }
}

impl ResourceInterface for FakeResources {
    type Error = FakeResourceError;

    fn access(
        &mut self,
        resource_id: ResourceId,
        operation_id: OperationId,
        _parameters: &[Value],
    ) -> Result<crate::data::Value, Self::Error> {
        match (resource_id.into(), operation_id.into()) {
            (0, 0) => Ok(Value::Integer(42)),
            (0, _) => Err(FakeResourceError::BadOperation),
            _ => Err(FakeResourceError::BadResource),
        }
    }
}
