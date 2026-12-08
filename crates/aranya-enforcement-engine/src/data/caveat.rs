use fugit::MicrosDurationU64;

use crate::data::Value;

#[derive(Debug, thiserror::Error)]
pub enum CaveatFailure {
    #[error("Parameter Out Of Range")]
    ParameterOutOfRange,
    #[error("Invalid Value Type")]
    InvalidValueType,
    #[error("Condition Failed")]
    ConditionFailed,
}

#[derive(Debug, Clone)]
pub enum CaveatOperation {
    MaskedEquality(u64, u64),
    Range(u64, u64),
    BitwiseAnd(u64),
    BitwiseOr(u64),
    TokenBucket(u64, u64, u64, MicrosDurationU64),
    BytesMatch(Vec<u8>),
    BytesPrefix(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Caveat {
    pub argument_number: u8,
    pub operation: CaveatOperation,
}

impl Caveat {
    pub fn evaluate(&self, parameters: &[Value]) -> Result<(), CaveatFailure> {
        if matches!(self.operation, CaveatOperation::TokenBucket(_, _, _, _)) {
            // Token bucket caveats don't operate on arguments, so they are handled specially
            return self.evaluate_token_bucket();
        }

        // Retrieve the parameter we're interested in
        let parameter = parameters
            .get(self.argument_number as usize)
            .ok_or(CaveatFailure::ParameterOutOfRange)?;

        // Check that the parameter has the right value for the caveat
        let pass = match (&self.operation, parameter) {
            (CaveatOperation::MaskedEquality(a, b), Value::Integer(argument)) => {
                (argument ^ a) & b == 0
            }
            (CaveatOperation::Range(a, b), Value::Integer(argument)) => {
                argument > a && argument < b
            }
            (CaveatOperation::BitwiseAnd(a), Value::Integer(argument)) => argument & a == *a,
            (CaveatOperation::BitwiseOr(a), Value::Integer(argument)) => argument & a > 0,
            (CaveatOperation::BytesMatch(x), Value::Bytes(argument)) => argument == x,
            (CaveatOperation::BytesPrefix(x), Value::Bytes(argument)) => {
                argument.len() >= x.len() && &argument[..x.len()] == x
            }
            // Token Bucket handled specially
            (CaveatOperation::TokenBucket(_, _, _, _), _) => unreachable!(),
            _ => return Err(CaveatFailure::InvalidValueType),
        };

        if pass {
            Ok(())
        } else {
            Err(CaveatFailure::ConditionFailed)
        }
    }

    fn evaluate_token_bucket(&self) -> Result<(), CaveatFailure> {
        todo!()
    }
}
