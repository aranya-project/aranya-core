use std::time::Instant;

use crate::data::Value;

/// Describes the ways in which [`Caveat`] access can fail.
#[derive(Debug, thiserror::Error)]
pub enum CaveatFailure {
    /// The parameter number is beyond the limits of the parameter list
    #[error("Parameter Out Of Range")]
    ParameterOutOfRange,
    /// The type of the value does not match the caveat operation
    #[error("Invalid Value Type")]
    InvalidValueType,
    /// The caveat was evaluated against a parameter and failed
    #[error("Condition Failed")]
    ConditionFailed,
    /// The caveat operation values have exceeded the range of a `u64`
    #[error("Integer Out of Range")]
    IntegerOutOfRange,
}

/// The operation performed by a [`Caveat`]. Each operation has tuple parameters which we label
/// `A`, `B`, `C`, and `D`.
#[derive(Debug, Clone)]
pub enum CaveatOperation {
    /// The parameter is masked against the first `A`, then tested for equality against `B`
    MaskedEquality(u64, u64),
    /// The parameter is greater than or equal to `A`, and less than `B`
    Range(u64, u64),
    /// The parameter is ANDed against `A`, then tested for equality against `A`
    BitwiseAnd(u64),
    /// The parameter is ANDed against `A`, then tested that it is not zero
    BitwiseOr(u64),
    /// A token bucket has a per-call cost `A`, a token bucket cap `B`, and a number of tokens in
    /// the bucket `C`. There is also a microsecond timestamp `D`. On evaluation, additional tokens
    /// are added to `C`, caluclated from the number of microseconds since the last evaluation
    /// stored in `D`. `C` is capped to `B`. If `A` is greater than `C`, the evaluation succeeds
    /// and `A` is subtracted from `C`. Otherwise, evaluation fails. Finally, the current
    /// microsecond timestamp is stored in `D`.
    TokenBucket(u64, u64, u64, Instant),
    /// The parameter must exactly match the byte string `A`
    BytesMatch(Vec<u8>),
    /// The parameter must exactly match `A` for the length of `A`
    BytesPrefix(Vec<u8>),
}

/// A caveat provides additional conditions on operation parameters, evaluated at call time.
#[derive(Debug, Clone)]
pub struct Caveat {
    /// The parameter number this caveat applies to
    pub parameter_number: u8,
    /// The operation of this caveat
    pub operation: CaveatOperation,
}

impl Caveat {
    /// Evaluate this caveat against a list of parameters
    pub fn evaluate(&mut self, parameters: &[Value]) -> Result<(), CaveatFailure> {
        if matches!(self.operation, CaveatOperation::TokenBucket(_, _, _, _)) {
            // Token bucket caveats don't operate on parameters, so they are handled specially
            return self.evaluate_token_bucket();
        }

        // Retrieve the parameter we're interested in
        let parameter = parameters
            .get(self.parameter_number as usize)
            .ok_or(CaveatFailure::ParameterOutOfRange)?;

        // Check that the parameter has the right value for the caveat
        let pass = match (&self.operation, parameter) {
            (CaveatOperation::MaskedEquality(a, b), Value::Integer(parameter)) => {
                (parameter ^ a) & b == 0
            }
            (CaveatOperation::Range(a, b), Value::Integer(parameter)) => {
                parameter > a && parameter < b
            }
            (CaveatOperation::BitwiseAnd(a), Value::Integer(parameter)) => parameter & a == *a,
            (CaveatOperation::BitwiseOr(a), Value::Integer(parameter)) => parameter & a > 0,
            (CaveatOperation::BytesMatch(x), Value::Bytes(parameter)) => parameter == x,
            (CaveatOperation::BytesPrefix(x), Value::Bytes(parameter)) => {
                parameter.len() >= x.len() && &parameter[..x.len()] == x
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

    /// Evaluates the token bucket
    fn evaluate_token_bucket(&mut self) -> Result<(), CaveatFailure> {
        let CaveatOperation::TokenBucket(a, b, c, d) = &mut self.operation else {
            unreachable!("Operation must be token bucket to get here");
        };

        let now = std::time::Instant::now();
        let add_tokens = (now - *d)
            .as_micros()
            .try_into()
            .map_err(|_| CaveatFailure::IntegerOutOfRange)?;
        let new_bucket_value = (*c)
            .checked_add(add_tokens)
            .ok_or(CaveatFailure::IntegerOutOfRange)?;
        *c = u64::min(new_bucket_value, *b);

        let result = if *c > *a {
            *c -= *a;
            Ok(())
        } else {
            Err(CaveatFailure::ConditionFailed)
        };

        *d = now;

        result
    }
}
