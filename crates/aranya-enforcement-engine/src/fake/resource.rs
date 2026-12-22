use crate::{
    data::{OperationId, ResourceId, Value},
    interface::ResourceInterface,
};

/// Errors produced by [`FakeResources`]
#[derive(Debug, thiserror::Error)]
pub enum FakeResourceError {
    #[error("Bad Resource")]
    BadResource,
    #[error("Bad Operation")]
    BadOperation,
}

/// A fake set of resources
#[derive(Debug)]
pub struct FakeResources {}

impl FakeResources {
    /// Create a new fake resource object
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
            (1, 0) => Ok(Value::Integer(0)),
            (0, _) => Err(FakeResourceError::BadOperation),
            _ => Err(FakeResourceError::BadResource),
        }
    }
}
