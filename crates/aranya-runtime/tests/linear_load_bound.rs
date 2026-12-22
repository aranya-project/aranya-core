//! Checks that a corrupt length prefix in a storage file can't trigger a huge
//! allocation. This is its own test binary because it needs a global allocator
//! to observe the size of allocation requests.

#![cfg(feature = "libc")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    assert_matches, fs,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    sync::atomic::{AtomicUsize, Ordering},
};

use aranya_runtime::{
    CmdId, GraphId, HeadSet, LocatedAddress, MaxCut, SegmentIndex, StorageError,
    linear::{FactCacheOffset, IoManager as _, Write as _, libc::FileManager},
};

/// Records the largest single allocation requested.
struct MaxAlloc;

static MAX_ALLOC: AtomicUsize = AtomicUsize::new(0);

// SAFETY: defers to `System` for everything.
unsafe impl GlobalAlloc for MaxAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        MAX_ALLOC.fetch_max(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as this function.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        MAX_ALLOC.fetch_max(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as this function.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as this function.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: MaxAlloc = MaxAlloc;

/// Offset of the first record in a storage file, after three control pages.
const FIRST_RECORD: u64 = 3 * 4096;

#[test]
fn corrupt_length_does_not_allocate() {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = FileManager::new(dir.path()).unwrap();
    let id = GraphId::transmute(CmdId::from_bytes([7; 32]));
    let heads = HeadSet::single(LocatedAddress {
        id: CmdId::from_bytes([1; 32]),
        segment: SegmentIndex::new(1),
        max_cut: MaxCut::new(1),
    });

    // The head set is the only record in the file.
    let mut writer = manager.create(id).unwrap();
    writer.commit(&heads, FactCacheOffset::new(1)).unwrap();
    drop(writer);

    let path = fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let file_len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    let mut prefix = [0u8; 4];
    file.seek(SeekFrom::Start(FIRST_RECORD)).unwrap();
    file.read_exact(&mut prefix).unwrap();
    assert_ne!(u32::from_be_bytes(prefix), 0, "no record at this offset");
    file.seek(SeekFrom::Start(FIRST_RECORD)).unwrap();
    file.write_all(&u32::MAX.to_be_bytes()).unwrap();

    let writer = manager.open(id).unwrap().unwrap();
    MAX_ALLOC.store(0, Ordering::Relaxed);
    let result = writer.heads();
    let max_alloc = MAX_ALLOC.load(Ordering::Relaxed);

    assert_matches!(result, Err(StorageError::IoError));
    assert!(
        max_alloc <= file_len,
        "allocated {max_alloc} bytes for a {file_len} byte file"
    );
}
