use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    ops::DerefMut as _,
    sync::{Arc, Mutex, mpsc},
    thread::sleep,
    time::Duration,
};

use anyhow::Result;
use aranya_runtime::{
    ClientState, GraphId, LibcSpill, RuntimeBuffers,
    policy::{PolicyStore, Sink},
    storage::{StorageProvider, linear::testing::MemStorageProvider},
    testing::protocol::{TestActions, TestEffect, TestPolicyStore, TestSink},
};
use aranya_tcp_syncer::{Syncer, run_syncer};
use test_log::test;

#[test]
fn test_sync() -> Result<()> {
    let client1 = make_client();
    let mut buffers = RuntimeBuffers::new();
    let spill_dir = std::env::temp_dir();
    let make_spill = || LibcSpill::new(&spill_dir);
    let sink1 = Arc::new(Mutex::new(TestSink::new()));
    let (tx, rx) = mpsc::channel();
    let server_addr1 = get_server()?;
    let syncer1 = Arc::new(Mutex::new(Syncer::new(
        Arc::clone(&client1),
        Arc::clone(&sink1),
        tx,
        server_addr1.local_addr()?,
        &std::env::temp_dir(),
    )?));

    let client2 = make_client();
    let sink2 = Arc::new(Mutex::new(TestSink::new()));

    let graph_id = client1.lock().unwrap().new_graph(
        &0u64.to_be_bytes(),
        TestActions::Init(0),
        sink1.lock().unwrap().deref_mut(),
    )?;

    let addr1 = spawn_syncer(Arc::clone(&syncer1), rx, server_addr1)?;
    sleep(Duration::from_millis(100));
    syncer1.lock().unwrap().push(graph_id)?;

    for i in 0..6 {
        let action = TestActions::SetValue(i, i);
        sink1.lock().unwrap().add_expectation(TestEffect::Got(i));
        client1.lock().unwrap().action(
            graph_id,
            sink1.lock().unwrap().deref_mut(),
            action,
            &mut buffers,
            make_spill,
        )?;
    }
    assert_eq!(sink1.lock().unwrap().count(), 0);

    for i in 0..6 {
        sink2.lock().unwrap().add_expectation(TestEffect::Got(i));
    }
    let (tx, _) = mpsc::channel();
    let server_addr2 = get_server()?;
    let mut syncer2 = Syncer::new(
        Arc::clone(&client2),
        Arc::clone(&sink2),
        tx,
        server_addr2.local_addr()?,
        &std::env::temp_dir(),
    )?;
    syncer2.sync(
        client2.lock().unwrap().deref_mut(),
        addr1,
        sink2.lock().unwrap().deref_mut(),
        graph_id,
    )?;
    assert_eq!(sink2.lock().unwrap().count(), 0);

    Ok(())
}

/// Performs action `value` on `client`, expecting its effect in `sink`,
/// and tells `syncer` to push it.
fn act<PS, SP, S>(
    client: &Mutex<ClientState<TestPolicyStore, MemStorageProvider>>,
    sink: &Mutex<TestSink>,
    syncer: &Mutex<Syncer<PS, SP, S>>,
    graph_id: GraphId,
    value: u64,
) -> Result<()>
where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
{
    let spill_dir = std::env::temp_dir();
    let mut buffers = RuntimeBuffers::new();
    sink.lock()
        .expect("poisoned")
        .add_expectation(TestEffect::Got(value));
    client.lock().expect("poisoned").action(
        graph_id,
        sink.lock().expect("poisoned").deref_mut(),
        TestActions::SetValue(value, value),
        &mut buffers,
        || LibcSpill::new(&spill_dir),
    )?;
    syncer.lock().expect("poisoned").push(graph_id)?;
    Ok(())
}

#[test]
fn test_sync_subscribe() -> Result<()> {
    let client1 = make_client();
    let sink1 = Arc::new(Mutex::new(TestSink::new()));
    let (tx1, rx1) = mpsc::channel();
    let server_addr1 = get_server()?;
    let syncer1 = Arc::new(Mutex::new(Syncer::new(
        Arc::clone(&client1),
        Arc::clone(&sink1),
        tx1,
        server_addr1.local_addr()?,
        &std::env::temp_dir(),
    )?));

    let client2 = make_client();
    let sink2 = Arc::new(Mutex::new(TestSink::new()));
    let (tx2, rx2) = mpsc::channel();
    let server_addr2 = get_server()?;
    let syncer2 = Arc::new(Mutex::new(Syncer::new(
        Arc::clone(&client2),
        Arc::clone(&sink2),
        tx2,
        server_addr2.local_addr()?,
        &std::env::temp_dir(),
    )?));

    let graph_id = client1.lock().unwrap().new_graph(
        &0u64.to_be_bytes(),
        TestActions::Init(0),
        sink1.lock().unwrap().deref_mut(),
    )?;

    let addr1 = spawn_syncer(Arc::clone(&syncer1), rx1, server_addr1)?;
    let addr2 = spawn_syncer(Arc::clone(&syncer2), rx2, server_addr2)?;
    let subscribe = |remain_open, max_bytes| {
        syncer2.lock().unwrap().subscribe(
            client2.lock().unwrap().deref_mut(),
            graph_id,
            remain_open,
            max_bytes,
            addr1,
        )
    };

    for i in 0..6 {
        sink2.lock().unwrap().add_expectation(TestEffect::Got(i));
    }
    // Client 2 lacks the graph, so this subscribe is not taken up yet.
    syncer1.lock().unwrap().subscribe(
        client1.lock().unwrap().deref_mut(),
        graph_id,
        5,
        u64::MAX,
        addr2,
    )?;
    subscribe(5, u64::MAX)?;

    for i in 0..6 {
        act(&client1, &sink1, &syncer1, graph_id, i)?;
    }

    // All of the actions should be pushed to client2.
    sleep(Duration::from_millis(100));
    assert_eq!(sink1.lock().unwrap().count(), 0);
    assert_eq!(sink2.lock().unwrap().count(), 0);

    subscribe(1, u64::MAX)?;
    // The subscription should have expired after this.
    sleep(Duration::from_millis(1100));

    act(&client1, &sink1, &syncer1, graph_id, 7)?;
    sink2.lock().unwrap().add_expectation(TestEffect::Got(7));
    sleep(Duration::from_millis(100));
    assert_eq!(sink1.lock().unwrap().count(), 0);
    // Sink 2 should not receive the push because the subscription expired.
    assert_eq!(sink2.lock().unwrap().count(), 1);

    // Subscribing again catches client 2 up at once.
    subscribe(5, u64::MAX)?;
    sleep(Duration::from_millis(100));
    assert_eq!(sink2.lock().unwrap().count(), 0);

    // A budget too small for the next push ends the subscription.
    subscribe(5, 1)?;
    act(&client1, &sink1, &syncer1, graph_id, 8)?;
    sink2.lock().unwrap().add_expectation(TestEffect::Got(8));
    sleep(Duration::from_millis(100));
    assert_eq!(sink1.lock().unwrap().count(), 0);
    assert_eq!(sink2.lock().unwrap().count(), 1);

    subscribe(5, u64::MAX)?;
    sleep(Duration::from_millis(100));
    assert_eq!(sink2.lock().unwrap().count(), 0);
    syncer2.lock().unwrap().unsubscribe(graph_id, addr1)?;
    sleep(Duration::from_millis(100));

    act(&client1, &sink1, &syncer1, graph_id, 9)?;
    sink2.lock().unwrap().add_expectation(TestEffect::Got(9));
    sleep(Duration::from_millis(100));
    assert_eq!(sink1.lock().unwrap().count(), 0);
    // Sink 2 should not receive the push because the client unsubscribed.
    assert_eq!(sink2.lock().unwrap().count(), 1);

    Ok(())
}

fn get_server() -> Result<TcpListener> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)
}

fn spawn_syncer<PS, SP, S>(
    syncer: Arc<Mutex<Syncer<PS, SP, S>>>,
    receiver: mpsc::Receiver<GraphId>,
    server: TcpListener,
) -> Result<SocketAddr>
where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
    Syncer<PS, SP, S>: Send + 'static,
{
    let server_addr = server.local_addr()?;
    std::thread::spawn(|| run_syncer(syncer, server, receiver));
    Ok(server_addr)
}

fn make_client() -> Arc<Mutex<ClientState<TestPolicyStore, MemStorageProvider>>> {
    let engine = TestPolicyStore::new();
    let storage = MemStorageProvider::default();

    Arc::new(Mutex::new(ClientState::new(engine, storage, Some(()))))
}
