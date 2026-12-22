#![cfg(test)]

use std::fs;

use tracing::info;

use super::*;
use crate::{
    Address, CmdId, Command, GraphId, Perspective as _, PolicyId, Prior, Priority, StorageError,
    StorageProvider as _,
    storage::linear::{IoManager, LinearStorageProvider},
    testing::dsl::{StorageBackend, test_suite},
};

struct LinearBackend {
    tempdir: tempfile::TempDir,
}

impl StorageBackend for LinearBackend {
    type StorageProvider = LinearStorageProvider<FileManager>;

    fn provider(&mut self, client_id: u64) -> Self::StorageProvider {
        let dir = self.tempdir.path().join(client_id.to_string());
        fs::create_dir(&dir).unwrap();
        let manager = FileManager::new(&dir).unwrap();
        LinearStorageProvider::new(manager)
    }
}

test_suite!(|| {
    let tempdir = tempfile::tempdir().unwrap();
    info!(path = ?tempdir.path(), "using tempdir");
    LinearBackend { tempdir }
});

struct InitCommand;

impl Command for InitCommand {
    fn id(&self) -> CmdId {
        CmdId::from_bytes([1; 32])
    }
    fn parent(&self) -> Prior<Address> {
        Prior::None
    }
    fn policy(&self) -> Option<&[u8]> {
        Some(b"policy")
    }
    fn bytes(&self) -> &[u8] {
        b"init"
    }
}

/// Creates a graph holding only [`InitCommand`].
fn create_graph<FM: IoManager>(
    provider: &mut LinearStorageProvider<FM>,
) -> Result<GraphId, StorageError> {
    let mut perspective = provider.new_perspective(PolicyId::default());
    perspective.add_command(&InitCommand, Priority::Init)?;
    provider.new_storage(perspective).map(|(id, _)| id)
}

/// Opens a provider on `dir`, as a newly started process would.
fn open_provider(dir: &tempfile::TempDir) -> LinearStorageProvider<FileManager> {
    LinearStorageProvider::new(FileManager::new(dir.path()).unwrap())
}

fn file_count(dir: &tempfile::TempDir) -> usize {
    fs::read_dir(dir.path()).unwrap().count()
}

/// Removing a graph succeeds whether or not this process had opened it.
#[test]
fn test_remove_storage_never_opened() {
    let dir = tempfile::tempdir().unwrap();
    let id = create_graph(&mut open_provider(&dir)).unwrap();

    let mut provider = open_provider(&dir);
    assert_eq!(provider.remove_storage(id), Ok(()));
    assert_eq!(file_count(&dir), 0);
    assert_eq!(
        provider.get_storage(id).map(|_| ()),
        Err(StorageError::NoSuchStorage)
    );
}

/// Removing a graph that doesn't exist is `NoSuchStorage`, not an I/O error.
#[test]
fn test_remove_storage_missing() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = open_provider(&dir);
    let id = create_graph(&mut provider).unwrap();

    assert_eq!(provider.remove_storage(id), Ok(()));
    assert_eq!(
        provider.remove_storage(id),
        Err(StorageError::NoSuchStorage)
    );
}

/// If the file disappears while the graph is open, removal still drops the
/// open storage.
#[test]
fn test_remove_storage_file_already_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = open_provider(&dir);
    let id = create_graph(&mut provider).unwrap();
    open_provider(&dir).remove_storage(id).unwrap();

    assert_eq!(provider.remove_storage(id), Ok(()));
    assert_eq!(
        provider.get_storage(id).map(|_| ()),
        Err(StorageError::NoSuchStorage)
    );
}
