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

/// A failed `new_storage` must not leave a file behind, or the graph could
/// never be created. The second sync fails after the root was written, so
/// the leftover file would look committed.
#[test]
fn test_failed_new_storage_can_be_retried() {
    for failing_sync in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let mut provider = open_provider(&dir);

        fault::fail_nth_sync(failing_sync);
        assert_eq!(create_graph(&mut provider), Err(StorageError::IoError));
        assert_eq!(file_count(&dir), 0, "failing sync {failing_sync}");

        let id = create_graph(&mut provider).unwrap();
        drop(provider);
        assert!(open_provider(&dir).get_storage(id).is_ok());
    }
}

/// `new_storage` must not remove a graph that already exists on disk.
#[test]
fn test_new_storage_keeps_existing_graph() {
    let dir = tempfile::tempdir().unwrap();
    let id = create_graph(&mut open_provider(&dir)).unwrap();

    let mut provider = open_provider(&dir);
    assert_eq!(create_graph(&mut provider), Err(StorageError::IoError));
    assert!(provider.get_storage(id).is_ok());
}

/// A crash after the init segment is durable but before the root is written
/// leaves the graph absent, and it can be created again.
#[test]
fn test_crash_before_first_root_is_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let id = create_graph(&mut open_provider(&dir)).unwrap();
    zero_roots(&dir);

    let mut provider = open_provider(&dir);
    assert_eq!(
        provider.get_storage(id).map(|_| ()),
        Err(StorageError::NoSuchStorage)
    );
    assert_eq!(create_graph(&mut provider), Ok(id));
    drop(provider);
    assert!(open_provider(&dir).get_storage(id).is_ok());
}

/// Zeroes the root slots of the only file in `dir`.
fn zero_roots(dir: &tempfile::TempDir) {
    use std::os::unix::fs::FileExt as _;

    let entry = fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap();
    let file = fs::OpenOptions::new()
        .write(true)
        .open(entry.path())
        .unwrap();
    file.write_all_at(&[0; 2 * 4096], 4096).unwrap();
}
