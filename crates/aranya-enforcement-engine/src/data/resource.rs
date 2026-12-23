use std::vec::Vec;

use super::id::{CapabilityId, InstanceId, OperationId};
use crate::data::ResourceId;

pub type Foo = u32;

/// Represents a resource access
#[derive(Debug)]
pub struct Access {
    /// The resource being accessed
    pub resource_id: ResourceId,
    /// The operation on the resource
    pub operation_id: OperationId,
    /// The parameters for the access
    pub parameters: Vec<Value>,
    /// The capability that authorizes the access
    pub capability_id: CapabilityId,
    /// The application instance this access came from
    pub instance_id: InstanceId,
}

/// A value used in [`Access`] parameters
#[derive(Debug)]
pub enum Value {
    /// A 64-bit integer value
    Integer(u64),
    /// An arbitrary-length byte string
    Bytes(Vec<u8>),
}
