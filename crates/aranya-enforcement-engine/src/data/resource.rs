use std::vec::Vec;

use super::id::{CapabilityId, InstanceId, OperationId};
use crate::data::ResourceId;

pub type Foo = u32;

#[derive(Debug)]
pub struct Access {
    pub resource_id: ResourceId,
    pub operation_id: OperationId,
    pub parameters: Vec<Value>,
    pub capability_id: CapabilityId,
    pub instance_id: InstanceId,
}

#[derive(Debug)]
pub enum Value {
    Integer(u64),
    Bytes(Vec<u8>),
}
