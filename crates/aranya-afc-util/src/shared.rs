use aranya_crypto::{CipherSuite, EncryptionPublicKey};

/// Decodes a [`EncryptionPublicKey`].
pub(crate) fn decode_enc_pk<CS: CipherSuite>(
    bytes: &[u8],
) -> Result<
    EncryptionPublicKey<CS>,
    postcard::DeserializerError<postcard::UnexpectedEnd, core::convert::Infallible>,
> {
    postcard::from_bytes(bytes)
}
