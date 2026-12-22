#![cfg(test)]
#![allow(clippy::panic)]

//! Tests that a [`VmPolicy`] refuses commands whose structure does not match
//! their flavor before running any of their policy code.
//!
//! [`VmPolicy`]: aranya_runtime::VmPolicy

use std::{assert_matches, borrow::Borrow as _, sync::Arc};

use aranya_crypto::{
    BaseId, DeviceId, Rng, SigningKey,
    default::{DefaultCipherSuite, DefaultEngine},
    policy::Cmd,
};
use aranya_policy_compiler::Compiler;
use aranya_policy_lang::lang::parse_policy_document;
use aranya_policy_vm::{Identifier, Machine, Struct, Value, ident};
use aranya_runtime::{
    Address, ClientError, ClientState, CmdId, Command, GraphId, NullSink, PolicyError, Prior,
    RuntimeBuffers, VmEffect, mem_spill,
    policy::{Sink, store::testing::NullStore},
    storage::linear::testing::MemStorageProvider,
    testing::vm::{TestPolicyStore, random_seal_ctx},
    vm_action,
    vm_policy::{FLAVORS, FfiSet, VmPolicyStore},
};
use test_log::test;

const POLICY: &str = r#"---
policy-version: 2
---

```policy
fact Key[]=>{key: bytes}

base[init] BaseInit {
    fields {
        key: bytes,
    }
    get_key(this, _dev: id) option[bytes] {
        return Some(this.key)
    }
}

base[basic] BaseBasic {
    get_key(_dev: id) option[bytes] {
        return match query Key[] {
            Some(f) => Some(f.key)
            None => None
        }
    }
}

base[finalize] BaseFinalize {
    get_key(_dev: id) option[bytes] {
        return match query Key[] {
            Some(f) => Some(f.key)
            None => None
        }
    }
}

effect Ran { n: int }

command Init with BaseInit {
    fields {
        n: int,
    }
    policy(this) {
        finish {
            create Key[]=>{key: this.key}
            emit Ran { n: this.n }
        }
    }
}

action[init] initialize(n: int, key: bytes) {
    publish Init { key: key, n: n }
}

command Basic with BaseBasic {
    attributes { priority: 0 }
    fields {
        n: int,
    }
    policy(this) {
        finish {
            emit Ran { n: this.n }
        }
    }
}

command Finalize with BaseFinalize {
    fields {
        n: int,
    }
    policy(this) {
        finish {
            emit Ran { n: this.n }
        }
    }
}
```
"#;

type Key = SigningKey<DefaultCipherSuite>;
type Client = ClientState<TestPolicyStore, MemStorageProvider>;

fn new_policy_store() -> TestPolicyStore {
    let (eng, _) = DefaultEngine::from_entropy(Rng);
    VmPolicyStore::new(NullStore, Arc::new(eng), FfiSet::new())
}

/// The compiled policy, and a machine with which to serialize its commands.
fn compile_policy() -> (Vec<u8>, Machine) {
    let ast = parse_policy_document(POLICY).unwrap();
    let module = Compiler::new(&ast).flavors(&FLAVORS).compile().unwrap();
    let bytes = module.write_to_vec().unwrap();
    (bytes, Machine::from_module(module).unwrap())
}

/// Collects effects and checks that every `begin` is closed.
#[derive(Default)]
struct TestSink {
    open: bool,
    pending: Vec<VmEffect>,
    committed: usize,
}

impl Sink<VmEffect> for TestSink {
    fn begin(&mut self) {
        assert!(!self.open, "sink was left open");
        self.open = true;
    }
    fn consume(&mut self, effect: VmEffect) {
        self.pending.push(effect);
    }
    fn rollback(&mut self) {
        self.open = false;
        self.pending.clear();
    }
    fn commit(&mut self) {
        self.open = false;
        self.committed = self.committed.checked_add(self.pending.len()).unwrap();
        self.pending.clear();
    }
}

/// The wire format of a command's data.
#[derive(serde::Serialize)]
struct WireData<'a> {
    author_id: DeviceId,
    kind: Identifier,
    serialized_fields: &'a [u8],
    signature: &'a [u8],
}

struct WireCommand {
    id: CmdId,
    parent: Prior<Address>,
    policy: Option<Vec<u8>>,
    data: Vec<u8>,
}

impl Command for WireCommand {
    fn id(&self) -> CmdId {
        self.id
    }
    fn parent(&self) -> Prior<Address> {
        self.parent
    }
    fn policy(&self) -> Option<&[u8]> {
        self.policy.as_deref()
    }
    fn bytes(&self) -> &[u8] {
        &self.data
    }
}

/// Seal a command with a valid ID and signature for its flavor, but with
/// whichever parent and policy we like.
fn seal(
    machine: &Machine,
    key: &Key,
    kind: Identifier,
    parent: Prior<Address>,
    policy: Option<&[u8]>,
) -> WireCommand {
    let mut fields = vec![(ident!("n"), Value::Int(9))];
    if kind == "Init" {
        let key = postcard::to_allocvec(&key.public().unwrap()).unwrap();
        fields.push((ident!("key"), Value::Bytes(key)));
    }
    let payload = machine
        .serialize_struct(&Struct::new(kind.clone(), fields))
        .unwrap();

    let parent_id = match parent {
        Prior::None => CmdId::default(),
        Prior::Single(p) => p.id,
        Prior::Merge(..) => panic!("not a merge"),
    };
    let name = kind.as_str();
    let data = payload.as_slice();
    let cmd = match name {
        "Init" => Cmd::Init {
            name,
            data,
            policy: policy.unwrap_or_default(),
        },
        "Basic" => Cmd::Basic {
            name,
            parent_id: &parent_id,
            data,
        },
        "Finalize" => Cmd::Finalize {
            name,
            parent_id: &parent_id,
            fact_root: &BaseId::default(),
            data,
            policy: policy.unwrap_or_default(),
        },
        _ => panic!("unknown command {name}"),
    };
    let (signature, id) = key.sign_cmd(cmd).unwrap();
    let signature = signature.to_bytes();

    let data = postcard::to_allocvec(&WireData {
        author_id: DeviceId::default(),
        kind,
        serialized_fields: &payload,
        signature: signature.borrow(),
    })
    .unwrap();
    WireCommand {
        id,
        parent,
        policy: policy.map(<[u8]>::to_vec),
        data,
    }
}

/// Create a graph, returning its client, ID, head and author's key.
fn new_graph(policy: &[u8]) -> (Client, GraphId, Address, Key) {
    let (seal_ctx, public_key) = random_seal_ctx();
    let key = seal_ctx.key.clone();
    let mut client = ClientState::new(
        new_policy_store(),
        MemStorageProvider::default(),
        Some(seal_ctx),
    );
    let graph = client
        .new_graph(policy, vm_action!(initialize(0, public_key)), &mut NullSink)
        .unwrap();
    let head = client.head_address(graph).unwrap();
    (client, graph, head, key)
}

/// An init command with a parent is self-certifying: anybody can sign one. It
/// must be refused without running, and so without replacing the graph's key.
#[test]
fn test_init_with_parent_rejected() {
    let (policy, machine) = compile_policy();
    let (mut client, graph, head, _) = new_graph(&policy);
    let mut buffers = RuntimeBuffers::new();
    let mut sink = TestSink::default();
    let mut trx = client.transaction(graph);

    // A key which the graph has never seen.
    let attacker = Key::new(Rng);

    let parent = Prior::Single(head);
    let cmd = seal(
        &machine,
        &attacker,
        ident!("Init"),
        parent,
        Some(b"whatever"),
    );
    let err = client
        .add_commands(&mut trx, &mut sink, &[cmd], &mut buffers, mem_spill)
        .expect_err("init with parent must be refused");
    assert_matches!(err, ClientError::PolicyError(PolicyError::Rejected));

    // Reusing the transaction, the attacker's key must still be unknown.
    let cmd = seal(&machine, &attacker, ident!("Basic"), parent, None);
    client
        .add_commands(&mut trx, &mut sink, &[cmd], &mut buffers, mem_spill)
        .expect_err("attacker's key must not be in the graph");

    assert!(!sink.open);
    assert_eq!(sink.committed, 0);
}

/// Policy bytes must be present on exactly init and finalize commands.
#[test]
fn test_policy_presence_must_match_flavor() {
    let (policy, machine) = compile_policy();
    let (mut client, graph, head, key) = new_graph(&policy);
    let parent = Prior::Single(head);

    for (kind, cmd_policy, ok) in [
        (ident!("Init"), None, false),
        (ident!("Basic"), Some(policy.as_slice()), false),
        (ident!("Basic"), None, true),
        (ident!("Finalize"), None, false),
        (ident!("Finalize"), Some(policy.as_slice()), true),
    ] {
        let has_policy = cmd_policy.is_some();
        let cmd = seal(&machine, &key, kind.clone(), parent, cmd_policy);
        let mut sink = TestSink::default();
        let mut trx = client.transaction(graph);
        let res = client.add_commands(
            &mut trx,
            &mut sink,
            &[cmd],
            &mut RuntimeBuffers::new(),
            mem_spill,
        );
        if ok {
            assert_matches!(res, Ok(1), "{kind} has_policy={has_policy}");
        } else {
            assert_matches!(
                res,
                Err(ClientError::PolicyError(PolicyError::Rejected)),
                "{kind} has_policy={has_policy}"
            );
        }
        assert!(!sink.open);
        assert_eq!(sink.committed, usize::from(ok));
    }
}

/// Only an init command can start a graph.
#[test]
fn test_non_init_without_parent_rejected() {
    let (policy, machine) = compile_policy();
    let key = Key::new(Rng);

    for kind in [ident!("Basic"), ident!("Finalize")] {
        let cmd = seal(&machine, &key, kind.clone(), Prior::None, Some(&policy));
        let mut client = ClientState::new(new_policy_store(), MemStorageProvider::default(), None);
        let mut trx = client.transaction(GraphId::transmute(cmd.id));
        let res = client.add_commands(
            &mut trx,
            &mut NullSink,
            &[cmd],
            &mut RuntimeBuffers::new(),
            mem_spill,
        );
        assert_matches!(
            res,
            Err(ClientError::PolicyError(PolicyError::Rejected)),
            "{kind}"
        );
    }
}
