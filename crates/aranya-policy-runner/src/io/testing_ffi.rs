//! Testing FFI
//!
//! An FFI for `preamble:` sections that provides utility functions for
//! creating specific or random values.
//!
//! ## `function random_bytes(n: int) bytes`
//!
//! Generate `n` random bytes.
//!
//! ## `function random_id() id`
//!
//! Generate a random ID.
//!
//! ## `function random_key() bytes`
//!
//! Generate a random key. The secret portion of the key is stored
//! in the keystore.
//!
//! ## `function device_key() bytes`
//!
//! The public part of the runner device's signing key pair. Commands
//! are signed with the private part, so this is the key that verifies
//! them.
//!
//! ## `function bytes_from_hex(hex_str: string) bytes`
//!
//! Convert a hex string into bytes. The number of hex digits must
//! be a multiple of 2.
//!
//! ## `function id_from_hex(hex_str: string) id`
//!
//! Convert a hex string into an ID. The hex string must have
//! exactly 64 hex digits.
use std::{cell::RefCell, ops::DerefMut as _};

use aranya_crypto::{BaseId, Engine, KeyStore, KeyStoreExt as _, SigningKey, id::IdExt as _};
use aranya_policy_vm::{
    CommandContext, MachineError, MachineErrorType, MachineIOError, Text, ffi::ffi,
};

/// TestingFFI contains utility functions for generating bytes and ids
/// for various testing needs.
///
/// It is not expected that you will instantiate this yourself, as it is
/// not useful outside of the policy runner framework.
#[doc(hidden)]
pub struct TestingFfi<'o, KS> {
    // RefCell is needed here because the FFI traits only allow
    // functions to be called with `&self` but we need to be able to
    // mutate the keystore when generating keys. And it takes a `&mut`
    // because we do not own the keystore but it doesn't need to be
    // accessed concurrently while the preamble is being executed (which
    // would necessitate something like Arc<Mutex<KS>>).
    keystore: RefCell<&'o mut KS>,
    // The public part of the runner device's signing key pair.
    device_key: &'o [u8],
}

impl<'o, KS> TestingFfi<'o, KS> {
    #[doc(hidden)]
    pub fn new(keystore: &'o mut KS, device_key: &'o [u8]) -> Self {
        Self {
            keystore: RefCell::new(keystore),
            device_key,
        }
    }
}

#[ffi(module = "testing")]
impl<'o, KS: KeyStore> TestingFfi<'o, KS> {
    #[ffi_export(def = "function random_bytes(n: int) bytes")]
    pub fn random_bytes<E: Engine>(
        &self,
        _ctx: &CommandContext,
        eng: &E,
        n: i64,
    ) -> Result<Vec<u8>, MachineError> {
        if n <= 0 {
            return Err(MachineError::new(MachineErrorType::Unknown(
                "Must generate one or more bytes in testing::random_bytes()".to_string(),
            )));
        }
        // checked by above if statement
        #[allow(clippy::cast_sign_loss)]
        let n = n as usize;
        // really wish there was a way to generate random values without zeroing the buffer first
        let mut v = vec![0; n];
        eng.fill_bytes(&mut v);
        Ok(v)
    }

    #[ffi_export(def = "function random_id() id")]
    pub fn random_id<E: Engine>(
        &self,
        _ctx: &CommandContext,
        eng: &E,
    ) -> Result<BaseId, MachineError> {
        Ok(BaseId::random(eng))
    }

    #[ffi_export(def = "function random_key() bytes")]
    pub fn random_key<E: Engine>(
        &self,
        _ctx: &CommandContext,
        eng: &E,
    ) -> Result<Vec<u8>, MachineError> {
        let sk: SigningKey<E::CS> = SigningKey::new(eng);
        let mut refmut = self.keystore.try_borrow_mut().map_err(|e| {
            tracing::error!("Keystore could not be borrowed: {e}");
            MachineError::new(MachineErrorType::IO(MachineIOError::Internal))
        })?;
        let keystore = refmut.deref_mut();
        keystore.insert_key(eng, sk.clone()).map_err(|e| {
            tracing::error!("Unable to insert key into keystore: {e}");
            MachineError::new(MachineErrorType::IO(MachineIOError::Internal))
        })?;
        let pk = sk
            .public()
            .expect("could not get public key from secret key");
        postcard::to_allocvec(&pk).map_err(|e| {
            tracing::error!("Could not serialize pubkey: {e}");
            MachineError::new(MachineErrorType::Unknown(
                "Could not serialize pubkey".to_string(),
            ))
        })
    }

    #[ffi_export(def = "function device_key() bytes")]
    pub fn device_key<E: Engine>(
        &self,
        _ctx: &CommandContext,
        _eng: &E,
    ) -> Result<Vec<u8>, MachineError> {
        Ok(self.device_key.to_vec())
    }

    #[ffi_export(def = "function bytes_from_hex(hex_str: string) bytes")]
    pub fn bytes_from_hex<E: Engine>(
        &self,
        _ctx: &CommandContext,
        _eng: &E,
        hex_str: Text,
    ) -> Result<Vec<u8>, MachineError> {
        let s = hex_str.as_str();
        if !s.chars().count().is_multiple_of(2) {
            return Err(MachineError::new(MachineErrorType::Unknown(
                "string does not contain an even number of digits".to_string(),
            )));
        }
        if !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(MachineError::new(MachineErrorType::Unknown(
                "string does not contain entirely hex digits".to_string(),
            )));
        }
        let bytes: Vec<u8> = hex_str
            .char_indices()
            .step_by(2)
            .map(|(i, _)| {
                let i_plus_two = i.wrapping_add(2);
                u8::from_str_radix(&hex_str[i..i_plus_two], 16)
                    .expect("cannot fail as we already filtered the allowed characters")
            })
            .collect();
        Ok(bytes)
    }

    #[ffi_export(def = "function id_from_base58(b58_str: string) id")]
    pub fn id_from_base58<E: Engine>(
        &self,
        _ctx: &CommandContext,
        _eng: &E,
        b58_str: Text,
    ) -> Result<BaseId, MachineError> {
        BaseId::decode(b58_str).map_err(|_| {
            MachineError::new(MachineErrorType::Unknown(
                "Could not decode base58".to_string(),
            ))
        })
    }

    /// This exists purely to unit test the `PolicyVm` error variant in
    /// [`RunFile`](crate::RunFile).
    #[doc(hidden)]
    #[ffi_export(def = "function cause_machine_error() bool")]
    pub fn cause_machine_error<E: Engine>(
        &self,
        _ctx: &CommandContext,
        _eng: &E,
    ) -> Result<bool, MachineError> {
        Err(MachineError::new(MachineErrorType::Unknown(
            "BOO!".to_string(),
        )))
    }
}
