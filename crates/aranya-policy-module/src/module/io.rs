use alloc::vec::Vec;
use core::convert::Infallible;

use sha2::{
    Digest as _, Sha256,
    digest::{common::OutputSize, typenum::Unsigned as _},
};
use zerocopy::{CastError, FromBytes as _, IntoBytes as _, little_endian};

use crate::{Module, ModuleData, Version};

const MODULE_MAGIC: [u8; 8] = [0x50, 0x4d, 0x4f, 0x44, 0xcb, 0xb3, 0xcc, 0xbe];
pub(crate) const CHECKSUM_HASH_LEN: usize = OutputSize::<Sha256>::USIZE;

/// Errors that can be produced by reading or writing a module
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModuleIoError {
    /// Invalid version in header
    #[error("invalid version")]
    InvalidVersion,
    /// Serialization failed
    #[error("serialization failed")]
    Serialize(#[from] postcard::SerializerError<Infallible, Infallible>),
    /// Deserialization failed
    #[error("deserialization failed")]
    Deserialize(#[from] postcard::DeserializerError<postcard::UnexpectedEnd, Infallible>),
    /// zstd compression
    #[error("compression")]
    Compression,
    /// zstd decompression
    #[error("decompression")]
    Decompression,
    /// The source or destination slice is too small to fit the data
    #[error("insufficient space in target slice")]
    SliceTooSmall,
    /// Zerocopy conversion error
    #[error("zerocopy error")]
    ZeroCopy,
    /// The checksum didn't match when loading a module
    #[error("checksum mismatch")]
    ChecksumMismatch,
    /// The header magic did not match when loading a module
    #[error("bad header magic")]
    BadMagic,
    /// Conversion from usize to u32 was out-of-range
    #[error("integer size error")]
    IntSize(#[from] core::num::TryFromIntError),
    /// The module is otherwise corrupt or malformed
    #[error("corrupt")]
    Corrupt,
}

// details for these errors are elided as zrip's errors don't implement `core::error::Error`,
// and I don't expect they'd be useful anyway.
impl From<zrip::CompressError> for ModuleIoError {
    fn from(_: zrip::CompressError) -> Self {
        Self::Compression
    }
}

impl From<zrip::DecompressError> for ModuleIoError {
    fn from(_: zrip::DecompressError) -> Self {
        Self::Decompression
    }
}

// `zerocopy`'s errors are elided because they contain a slice reference I don't want to carry
// around in the error type.
impl From<CastError<&[u8], Header>> for ModuleIoError {
    fn from(_: CastError<&[u8], Header>) -> Self {
        Self::ZeroCopy
    }
}

// This does not use regular postcard serialization because we want all fields to be fixed-width
#[derive(
    Debug,
    PartialEq,
    Eq,
    zerocopy::IntoBytes,
    zerocopy::FromBytes,
    zerocopy::Immutable,
    zerocopy::KnownLayout,
)]
#[repr(C)]
struct Header {
    magic: [u8; 8],
    version: little_endian::U32,
    size: little_endian::U32,
    uncompressed_size: little_endian::U32,
}

impl Default for Header {
    fn default() -> Self {
        Self {
            magic: MODULE_MAGIC,
            version: 0.into(),
            size: 0.into(),
            uncompressed_size: 0.into(),
        }
    }
}

impl Header {
    const LEN: usize = size_of::<Self>();
}

impl Module {
    /// Write a module to a vec.
    pub fn write_to_vec(&self) -> Result<Vec<u8>, ModuleIoError> {
        let module_data = match &self.data {
            ModuleData::V0(m) => postcard::to_vec(&m)?,
            ModuleData::V1(m) => postcard::to_vec(&m)?,
        };

        let mut output = zrip::compress(&module_data, 4)?;

        // It should be exceedingly unlikely we can overflow a `usize` here, so I'm just using
        // `saturating_add()`. Even if the impossible happens and this reaches overflow, saturation
        // will keep it at `usize::MAX`, where the conversion to `u32` will fail later.
        let header_data_len = output.len().saturating_add(Header::LEN);
        let header_data_checksum_len = header_data_len.saturating_add(CHECKSUM_HASH_LEN);

        let h = Header {
            version: self.version().to_u32().into(),
            size: u32::try_from(header_data_checksum_len)?.into(),
            uncompressed_size: u32::try_from(module_data.len())?.into(),
            ..Default::default()
        };

        prepend(&mut output, h.as_bytes());

        let hash: [u8; CHECKSUM_HASH_LEN] = Sha256::digest(&output).into();
        output.extend_from_slice(&hash);

        Ok(output)
    }

    /// Write a module to a mutable slice.
    ///
    /// The slice need to be large enough to contain the serialized module, or it will
    /// return [`ModuleIoError::SliceTooSmall`]. But since this process involves serialization and
    /// compression, it is not generally possible to know that size ahead of time.
    pub fn write_to_slice(&self, s: &mut [u8]) -> Result<usize, ModuleIoError> {
        if s.len() < Header::LEN {
            return Err(ModuleIoError::SliceTooSmall);
        }
        let after_header = &mut s[Header::LEN..];
        let module_data = match &self.data {
            ModuleData::V0(m) => postcard::to_vec(&m)?,
            ModuleData::V1(m) => postcard::to_vec(&m)?,
        };
        let compressed_size = zrip::compress_into(&module_data, after_header, 4)?;
        // It should be exceedingly unlikely we can overflow a `usize` here, so I'm just using
        // `saturating_add()`. Even if the impossible happens and this reaches overflow, saturation
        // will keep it at `usize::MAX`, where the conversion to `u32` will fail later.
        let header_data_len = compressed_size.saturating_add(Header::LEN);
        let header_data_checksum_len = header_data_len.saturating_add(CHECKSUM_HASH_LEN);
        if s.len() < header_data_checksum_len {
            return Err(ModuleIoError::SliceTooSmall);
        }

        let h = Header {
            version: self.version().to_u32().into(),
            size: u32::try_from(header_data_checksum_len)?.into(),
            uncompressed_size: u32::try_from(module_data.len())?.into(),
            ..Default::default()
        };
        h.write_to_prefix(s)
            .map_err(|_| ModuleIoError::SliceTooSmall)?;

        let hash: [u8; CHECKSUM_HASH_LEN] = Sha256::digest(&s[..header_data_len]).into();
        s[header_data_len..header_data_checksum_len].copy_from_slice(&hash);

        Ok(header_data_checksum_len)
    }

    /// Read a module from a slice.
    ///
    /// The slice does not have to be exactly sized; the module header will read only the bytes
    /// necessary. If there are not enough bytes in the slice according to the header, this will
    /// return [`ModuleIoError::SliceTooSmall`].
    pub fn read_from_slice(s: &[u8]) -> Result<Self, ModuleIoError> {
        let (h, _) = Header::ref_from_prefix(s)?;
        if h.magic != MODULE_MAGIC {
            return Err(ModuleIoError::BadMagic);
        }
        let header_data_checksum_len: usize = u32::from(h.size).try_into()?;
        if header_data_checksum_len > s.len() {
            return Err(ModuleIoError::SliceTooSmall);
        }
        if header_data_checksum_len < Header::LEN + CHECKSUM_HASH_LEN {
            return Err(ModuleIoError::Corrupt);
        }
        let header_data_len = header_data_checksum_len.saturating_sub(CHECKSUM_HASH_LEN);
        let checksum = &s[header_data_len..header_data_checksum_len];
        let computed_checksum: [u8; CHECKSUM_HASH_LEN] =
            Sha256::digest(&s[..header_data_len]).into();
        if checksum != computed_checksum {
            return Err(ModuleIoError::ChecksumMismatch);
        }
        let compressed_data = &s[Header::LEN..header_data_len];
        let uncompressed_size = u32::from(h.uncompressed_size).try_into()?;
        let data = zrip::decompress_with_limit(compressed_data, uncompressed_size)?;
        let module_data = match Version::try_from_u32(h.version.into()) {
            Some(Version::V0) => ModuleData::V0(postcard::from_bytes(&data)?),
            Some(Version::V1) => ModuleData::V1(postcard::from_bytes(&data)?),
            None => return Err(ModuleIoError::InvalidVersion),
        };
        Ok(Self { data: module_data })
    }
}

fn prepend(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(data);
    buf.rotate_right(data.len());
}

#[cfg(test)]
mod tests {
    use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
    use core::assert_matches;

    use sha2::{Digest as _, Sha256};
    use zerocopy::IntoBytes as _;

    use crate::{
        Module, ModuleData, ModuleIoError, ModuleV1,
        module::io::{CHECKSUM_HASH_LEN, Header},
        v1,
    };

    fn dummy_module() -> Module {
        Module {
            data: ModuleData::V1(ModuleV1 {
                program: v1::Program {
                    progmem: Box::new([]),
                    labels: BTreeMap::new(),
                    globals: BTreeMap::new(),
                    codemap: None,
                },
                contract: v1::Contract {
                    actions: Vec::new(),
                    commands: Vec::new(),
                    facts: Vec::new(),
                    structs: Vec::new(),
                    enums: Vec::new(),
                    ffis: Vec::new(),
                },
            }),
        }
    }

    /// Evil procedure which recomputes the hash of the module data for testing corrupted data
    /// normally protected by the checksum.
    fn recompute_checksum(s: &mut [u8]) {
        let hash_boundary = s.len().saturating_sub(CHECKSUM_HASH_LEN);
        let new_checksum: [u8; CHECKSUM_HASH_LEN] = Sha256::digest(&s[..hash_boundary]).into();
        s[hash_boundary..].copy_from_slice(&new_checksum);
    }

    #[test]
    fn test_round_trip() {
        let m = dummy_module();

        let mut buf = [0u8; 256];
        let n = m
            .write_to_slice(&mut buf)
            .expect("cannot write module to slice");
        println!("wrote {n} bytes");
        let m2 = Module::read_from_slice(&buf).expect("could not read module from slice");
        assert_eq!(m, m2);
    }

    #[test]
    fn test_short_header_read() {
        let buf = [0u8; 4];
        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::ZeroCopy);
    }

    #[test]
    fn test_short_write() {
        let m = dummy_module();
        let e = m
            .write_to_slice(&mut [])
            .expect_err("write_to_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::SliceTooSmall);
    }

    #[test]
    fn test_slightly_less_short_write() {
        let m = dummy_module();
        let mut buf = [0u8; Header::LEN];
        let e = m
            .write_to_slice(&mut buf)
            .expect_err("write_to_slice erroneously succeeded");
        // This produces a compression error because `write_to_slice` compresses directly into the
        // output buffer. If there is insufficient space, zrip errors.
        assert_eq!(e, ModuleIoError::Compression);
    }

    #[test]
    fn test_not_enough_space_for_checksum() {
        let m = dummy_module();
        let mut buf = [0u8; 43]; // magic 43 here calculated by hand and depends on serialization and compression
        let e = m
            .write_to_slice(&mut buf)
            .expect_err("write_to_slice erroneously succeeded");
        // Here compression has enough space to succeed, but there is not enough space to write the
        // checksum afterwards.
        assert_eq!(e, ModuleIoError::SliceTooSmall);
    }

    #[test]
    fn bad_checksum() {
        let m = dummy_module();
        let mut buf = [0u8; 256];
        let n = m.write_to_slice(&mut buf).expect("write_to_slice failed");

        let before_checksum = n.saturating_sub(CHECKSUM_HASH_LEN);
        buf[before_checksum..n].fill(0);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::ChecksumMismatch);
    }

    #[test]
    fn bad_magic() {
        let m = dummy_module();
        let mut buf = [0u8; 256];
        m.write_to_slice(&mut buf).expect("write_to_slice failed");

        buf[0..8].fill(0);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::BadMagic);
    }

    #[test]
    fn bad_decompression() {
        let m = dummy_module();
        let mut buf = [0u8; 256];
        let n = m.write_to_slice(&mut buf).expect("write_to_slice failed");

        buf[Header::LEN] = 0; // destroy the beginning of compressed data
        recompute_checksum(&mut buf[..n]);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::Decompression);
    }

    #[test]
    fn bad_version() {
        let m = dummy_module();
        let mut buf = [0u8; 256];
        let n = m.write_to_slice(&mut buf).expect("write_to_slice failed");

        buf[8..12].fill(0xFF); // corrupt the version field
        recompute_checksum(&mut buf[..n]);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_eq!(e, ModuleIoError::InvalidVersion);
    }

    #[test]
    fn bad_postcard() {
        let mut buf = [0u8; 256];

        let data_area = &mut buf[Header::LEN..];
        // just some data that doesn't fit the thing we expect to deserialize
        let bad_data = postcard::to_vec(&[1, 2, 3]).expect("could not serialize slice");
        let compressed_bad_data = zrip::compress(&bad_data, 4).expect("could not compress");
        data_area[..compressed_bad_data.len()].copy_from_slice(&compressed_bad_data);
        let new_total_size = Header::LEN
            .saturating_add(compressed_bad_data.len())
            .saturating_add(CHECKSUM_HASH_LEN);
        let new_header = Header {
            version: 1.into(),
            size: u32::try_from(new_total_size).unwrap().into(),
            uncompressed_size: u32::try_from(bad_data.len()).unwrap().into(),
            ..Default::default()
        };
        new_header
            .write_to_prefix(&mut buf)
            .expect("Could not write new header");
        recompute_checksum(&mut buf[..new_total_size]);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_matches!(e, ModuleIoError::Deserialize(_));
    }

    #[test]
    fn malformed_runt_module() {
        let mut buf = [0u8; Header::LEN + CHECKSUM_HASH_LEN - 4];
        let new_header = Header {
            version: 1.into(),
            size: u32::try_from(buf.len()).unwrap().into(),
            ..Default::default()
        };
        new_header
            .write_to_prefix(&mut buf)
            .expect("Could not write new header");
        recompute_checksum(&mut buf);

        let e = Module::read_from_slice(&buf).expect_err("read_from_slice erroneously succeeded");
        assert_matches!(e, ModuleIoError::Corrupt);
    }
}
