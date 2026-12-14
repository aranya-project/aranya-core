use rand::RngExt;

macro_rules! u64_id_type {
    ($name:ident) => {
        /// A 64-bit ID type
        #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Clone)]
        pub struct $name(u64);

        impl $name {
            /// Create a new random ID
            pub fn new_random<R: ::rand::Rng>(rng: &mut R) -> $name {
                $name(rng.random())
            }

            /// Create an ID with a given value
            pub const fn new(value: u64) -> $name {
                $name(value)
            }
        }

        impl ::core::convert::From<u64> for $name {
            fn from(value: u64) -> $name {
                $name(value)
            }
        }

        impl ::core::convert::From<$name> for u64 {
            fn from(value: $name) -> u64 {
                value.0
            }
        }
    };
}

u64_id_type!(CapabilityId);
u64_id_type!(ResourceId);
u64_id_type!(OperationId);
u64_id_type!(EpochId);
u64_id_type!(InstanceId);
