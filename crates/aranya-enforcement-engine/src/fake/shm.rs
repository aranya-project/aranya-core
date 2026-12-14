use std::sync::{Arc, RwLock};

use crate::interface::ShmInterface;

/// Errors produced by [`FakeShm`]
#[derive(Debug, thiserror::Error)]
pub enum FakeShmError {
    #[error("Busy")]
    Busy,
}

/// A fake shared memory implementation
#[derive(Debug)]
pub struct FakeShm<T> {
    inner: Arc<RwLock<T>>,
}

impl<T> FakeShm<T>
where
    T: Default,
{
    /// Create a new fake SHM with the default value of the inner type
    pub fn new() -> FakeShm<T> {
        FakeShm {
            inner: Arc::new(RwLock::new(T::default())),
        }
    }

    /// Shared access to SHM through an accessor function
    pub fn shm_read<F, V>(&self, accessor: F) -> Result<V, FakeShmError>
    where
        F: FnOnce(&T) -> V,
    {
        let data = self.inner.read().map_err(|_| FakeShmError::Busy)?;
        Ok(accessor(&data))
    }

    /// Mutable access to SHM through an accessor function
    pub fn shm_write<F>(&self, accessor: F) -> Result<(), FakeShmError>
    where
        F: FnOnce(&mut T) -> Result<(), FakeShmError>,
    {
        let mut data = self.inner.write().map_err(|_| FakeShmError::Busy)?;
        accessor(&mut data)
    }
}

impl<T> ShmInterface<T> for FakeShm<T>
where
    T: Default,
{
    type Error = FakeShmError;

    fn read<F, V>(&self, accessor: F) -> Result<V, Self::Error>
    where
        F: FnOnce(&T) -> V,
    {
        self.shm_read(accessor)
    }

    fn write<F>(&self, accessor: F) -> Result<(), Self::Error>
    where
        F: FnOnce(&mut T) -> Result<(), Self::Error>,
    {
        self.shm_write(accessor)
    }
}

impl<T, R> ShmInterface<T> for &R
where
    R: ShmInterface<T>,
{
    type Error = R::Error;

    fn read<F, V>(&self, accessor: F) -> Result<V, Self::Error>
    where
        F: FnOnce(&T) -> V,
    {
        R::read(self, accessor)
    }

    fn write<F>(&self, accessor: F) -> Result<(), Self::Error>
    where
        F: FnOnce(&mut T) -> Result<(), Self::Error>,
    {
        R::write(self, accessor)
    }
}

impl<T> Clone for FakeShm<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}
