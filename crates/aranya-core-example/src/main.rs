//! End-to-end aranya-core example using ifgen-typed actions and effects.
//!
//! This crate exercises the public surface of `aranya-core`. The runtime
//! types come from `aranya-core` directly; typed actions and effects come
//! from `aranya-core::ifgen` via build-time codegen against `policy.md`.
//! The FFI/compiler/VM crates are needed for one-time policy compilation
//! and FFI module wiring.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "example")]

use std::{fs, sync::Arc, time::Instant};

use anyhow::{Context as _, Result};
use aranya_core::{
    ClientState, GraphId, RuntimeBuffers, Sink,
    crypto::{DefaultCipherSuite, DefaultEngine, Rng},
    ifgen::Actionable as _,
    keystore::{
        DeviceId, EncryptionKey, Identified, IdentityKey, KeyStoreExt as _, MemStore, SigningKey,
    },
    policy::{FfiSet, FileStore, VmEffect, VmPolicyStore, VmSealCtx},
    storage::{FileManager, LibcSpill, LinearStorageProvider},
    sync::{Inbound, MAX_SYNC_MESSAGE_SIZE, PeerConfig, SyncContext, Syncer},
};
use aranya_device_ffi::FfiDevice as DeviceFfi;
use aranya_idam_ffi::Ffi as IdamFfi;
use aranya_perspective_ffi::FfiPerspective as PerspectiveFfi;
use aranya_policy_compiler::Compiler;
use aranya_policy_lang::lang::parse_policy_document;
use aranya_policy_vm::ffi::FfiModule as _;

#[allow(dead_code)]
mod policy;

use policy::{Effect, PublicKeys, add_device, increment_counter, init, set_counter};

// ---------------------------------------------------------------------------
// Type Aliases
// ---------------------------------------------------------------------------

type BS = FileStore;
type CS = DefaultCipherSuite;
type CE = Arc<DefaultEngine<Rng, CS>>;

struct PrintSink {
    effects: Vec<VmEffect>,
}

impl PrintSink {
    fn new() -> Self {
        Self {
            effects: Vec::new(),
        }
    }

    fn drain_and_print(&mut self, label: &str) {
        for eff in self.effects.drain(..) {
            match Effect::try_from(eff) {
                Ok(parsed) => println!("  [{label}] Effect: {parsed:?}"),
                Err(err) => println!("  [{label}] Effect parse failed: {err}"),
            }
        }
    }
}

impl Sink<VmEffect> for PrintSink {
    fn begin(&mut self) {}

    fn consume(&mut self, effect: VmEffect) {
        self.effects.push(effect);
    }

    fn rollback(&mut self) {}

    fn commit(&mut self) {}
}

// ---------------------------------------------------------------------------
// Device Setup
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct Device {
    engine: CE,
    store: MemStore,
    device_id: DeviceId,
    sign_id: <SigningKey<CS> as Identified>::Id,
    enc_id: <EncryptionKey<CS> as Identified>::Id,
    public_keys: PublicKeys,
}

impl Device {
    fn seal_ctx(&self) -> Result<VmSealCtx<CE>> {
        let key = self
            .store
            .get_key(&self.engine, self.sign_id)?
            .context("missing signing key")?;
        Ok(VmSealCtx {
            author: self.device_id,
            key,
        })
    }
}

fn create_device() -> Result<Device> {
    let (eng, _) = DefaultEngine::<_, DefaultCipherSuite>::from_entropy(Rng);
    let eng = Arc::new(eng);
    let mut store = MemStore::new();

    // Generate keys
    let device_id = store
        .insert_key(&eng, IdentityKey::<CS>::new(Rng))
        .context("insert IdentityKey")?;
    let sign_id = store
        .insert_key(&eng, SigningKey::<CS>::new(Rng))
        .context("insert SigningKey")?;
    let enc_id = store
        .insert_key(&eng, EncryptionKey::<CS>::new(Rng))
        .context("insert EncryptionKey")?;

    // Extract public keys
    let ident_pk = store
        .get_key::<_, IdentityKey<CS>>(&eng, device_id)
        .context("get IdentityKey")?
        .context("IdentityKey not found")?
        .public()?;
    let sign_pk = store
        .get_key::<_, SigningKey<CS>>(&eng, sign_id)
        .context("get SigningKey")?
        .context("SigningKey not found")?
        .public()?;
    let enc_pk = store
        .get_key::<_, EncryptionKey<CS>>(&eng, enc_id)
        .context("get EncryptionKey")?
        .context("EncryptionKey not found")?
        .public()?;

    // Serialize public keys
    let public_keys = PublicKeys {
        ident_key: postcard::to_allocvec(&ident_pk)?,
        sign_key: postcard::to_allocvec(&sign_pk)?,
        enc_key: postcard::to_allocvec(&enc_pk)?,
    };

    Ok(Device {
        engine: eng,
        store,
        device_id,
        sign_id,
        enc_id,
        public_keys,
    })
}

// ---------------------------------------------------------------------------
// Policy Compilation
// ---------------------------------------------------------------------------

const POLICY_SOURCE: &str = include_str!("policy.md");

fn create_policy_store(
    byte_store: FileStore,
    author: DeviceId,
    eng: CE,
    store: MemStore,
) -> Result<VmPolicyStore<BS, CE>> {
    let ffis = FfiSet::new()
        .with(DeviceFfi::new(author))?
        .with(IdamFfi::new(store))?
        .with(PerspectiveFfi)?;
    Ok(VmPolicyStore::new(byte_store, eng, ffis))
}

fn compile_policy() -> Result<Vec<u8>> {
    let ast = parse_policy_document(POLICY_SOURCE).context("parse policy document")?;
    let module = Compiler::new(&ast)
        .ffi_modules(&[
            DeviceFfi::SCHEMA,
            IdamFfi::<MemStore>::SCHEMA,
            PerspectiveFfi::SCHEMA,
        ])
        .flavors(&aranya_core::policy::FLAVORS)
        // TODO: remove test fail from example policy
        .allow_test_fail(true)
        .compile()
        .context("compile policy")?;

    module.write_to_vec().context("serialize module")
}

// ---------------------------------------------------------------------------
// Sync Helpers
// ---------------------------------------------------------------------------

/// `dest` pulls `graph_id` from `source`. Each side drives a [`Syncer`];
/// the "transport" hands each request straight to `source` and its reply
/// straight back, until `dest` has nothing more to ask for.
fn sync_graphs(
    graph_id: GraphId,
    source: &mut ClientState<VmPolicyStore<BS, CE>, LinearStorageProvider<FileManager>>,
    dest: &mut ClientState<VmPolicyStore<BS, CE>, LinearStorageProvider<FileManager>>,
    sink: &mut PrintSink,
    spill_dir: &std::path::Path,
) -> Result<()> {
    let mut source_syncer: Syncer<&str, Instant> = Syncer::new();
    let mut dest_syncer: Syncer<&str, Instant> = Syncer::new();
    let mut rt_buffers = RuntimeBuffers::new();
    let make_spill = || LibcSpill::new(spill_dir);
    let mut request = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
    let mut reply = vec![0u8; MAX_SYNC_MESSAGE_SIZE];

    dest_syncer.add_peer("source", graph_id, PeerConfig::immediate(), Instant::now())?;
    while let Some(outbound) = dest_syncer.next_outbound(
        Instant::now(),
        &mut SyncContext {
            client: dest,
            sink,
            buffers: &mut rt_buffers,
            rng: &Rng,
            make_spill,
        },
        &mut request,
    )? {
        let mut inbound = source_syncer.handle_incoming(
            "dest",
            &request[..outbound.len()],
            Instant::now(),
            &mut SyncContext {
                client: source,
                sink,
                buffers: &mut rt_buffers,
                rng: &Rng,
                make_spill,
            },
            &mut reply,
        )?;
        let token = outbound.into_token();
        // The source answers with replies until it has sent its last.
        loop {
            let Inbound::Reply { len, more } = inbound else {
                anyhow::bail!("poll was not answered");
            };
            dest_syncer.handle_reply(
                token.clone(),
                &reply[..len],
                Instant::now(),
                &mut SyncContext {
                    client: dest,
                    sink,
                    buffers: &mut rt_buffers,
                    rng: &Rng,
                    make_spill,
                },
            )?;
            let Some(more) = more else {
                break;
            };
            inbound = source_syncer.next_reply(
                &"dest",
                more,
                Instant::now(),
                &mut SyncContext {
                    client: source,
                    sink,
                    buffers: &mut rt_buffers,
                    rng: &Rng,
                    make_spill,
                },
                &mut reply,
            )?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// main() — Full Two-Device Demo (file-backed storage)
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    let storage_root = std::env::temp_dir().join("aranya-core-example");

    // Create per-device storage.

    let provider_a = LinearStorageProvider::new(
        FileManager::new({
            let dir = storage_root.join("graph_store_a");
            fs::create_dir_all(&dir).context("create graph_store_a dir")?;
            dir
        })
        .context("FileManager for device A")?,
    );
    let provider_b = LinearStorageProvider::new(
        FileManager::new({
            let dir = storage_root.join("graph_store_b");
            fs::create_dir_all(&dir).context("create graph_store_b dir")?;
            dir
        })
        .context("FileManager for device B")?,
    );

    let byte_store_a = FileStore::new({
        let dir = storage_root.join("policy_store_a");
        fs::create_dir_all(&dir).context("create policy_store_a dir")?;
        dir
    })
    .context("byte store for device A")?;
    let byte_store_b = FileStore::new({
        let dir = storage_root.join("policy_store_b");
        fs::create_dir_all(&dir).context("create policy_store_b dir")?;
        dir
    })
    .context("byte store for device B")?;

    println!("== Device Setup ==");

    // Step 1: Create Device A (owner)
    println!("\nStep 1: Creating Device A (owner)...");
    let dev_a = create_device()?;
    println!("  Device A ID: {}", dev_a.device_id);

    // Step 2: Create Device B (joiner)
    println!("\nStep 2: Creating Device B (joiner)...");
    let dev_b = create_device()?;
    println!("  Device B ID: {}", dev_b.device_id);

    // Step 3: Compile policy for Device A, create Client A
    println!("\n== Device A: Create Team ==");
    println!("\nStep 3: Compiling policy for Device A...");
    let seal_ctx_a = dev_a.seal_ctx()?;
    let policy_module = compile_policy()?;
    let policy_store_a =
        create_policy_store(byte_store_a, seal_ctx_a.author, dev_a.engine, dev_a.store)?;
    let mut cs_a = ClientState::new(policy_store_a, provider_a, Some(seal_ctx_a));
    let mut sink = PrintSink::new();
    let mut rt_buffers = RuntimeBuffers::new();
    let make_spill = || LibcSpill::new(&storage_root);

    // Step 4: Create graph with init action
    println!("\nStep 4: Creating graph (init)...");
    let graph_id = init(dev_a.public_keys, 42)
        .with_action(|action| cs_a.new_graph(&policy_module, action, &mut sink))
        .context("new_graph")?;
    sink.drain_and_print("Device A / init");
    println!("  Graph ID: {graph_id}");

    // Step 5: Add Device B
    println!("\n== Device A: Add Device B ==");
    println!("\nStep 5: Adding Device B...");
    add_device(dev_b.public_keys.clone())
        .with_action(|action| cs_a.action(graph_id, &mut sink, action, &mut rt_buffers, make_spill))
        .context("add_device")?;
    sink.drain_and_print("Device A / add_device");

    // Step 6: Set counter
    println!("\n== Device A: Application Commands ==");
    println!("\nStep 6: Setting counter(1) = 100...");
    set_counter(1, 100)
        .with_action(|action| cs_a.action(graph_id, &mut sink, action, &mut rt_buffers, make_spill))
        .context("set_counter")?;
    sink.drain_and_print("Device A / set_counter");

    // Step 7: Increment counter
    println!("\nStep 7: Incrementing counter(1) by 50...");
    increment_counter(1, 50)
        .with_action(|action| cs_a.action(graph_id, &mut sink, action, &mut rt_buffers, make_spill))
        .context("increment_counter")?;
    sink.drain_and_print("Device A / increment_counter");

    // Step 8: Compile policy for Device B, create Client B
    println!("\n== Sync: A -> B ==");
    println!("\nStep 8: Compiling policy for Device B...");
    let seal_ctx_b = dev_b.seal_ctx()?;
    let policy_store_b =
        create_policy_store(byte_store_b, seal_ctx_b.author, dev_b.engine, dev_b.store)?;
    let mut cs_b = ClientState::new(policy_store_b, provider_b, Some(seal_ctx_b));

    // Step 9: Sync graph from A to B
    println!("\nStep 9: Syncing A -> B...");
    sync_graphs(graph_id, &mut cs_a, &mut cs_b, &mut sink, &storage_root)?;
    sink.drain_and_print("Device B / sync from A");

    // Step 10: Device B runs its own action
    println!("\n== Device B: Own Action ==");
    println!("\nStep 10: Device B incrementing counter(1) by 25...");
    increment_counter(1, 25)
        .with_action(|action| cs_b.action(graph_id, &mut sink, action, &mut rt_buffers, make_spill))
        .context("Device B increment_counter")?;
    sink.drain_and_print("Device B / increment_counter");

    // Step 11: Sync B -> A
    println!("\n== Sync: B -> A ==");
    println!("\nStep 11: Syncing B -> A...");
    sync_graphs(graph_id, &mut cs_b, &mut cs_a, &mut sink, &storage_root)?;
    sink.drain_and_print("Device A / sync from B");

    println!("\n== Done! ==");

    // Clean up temp storage.
    let _ = fs::remove_dir_all(&storage_root);
    Ok(())
}
