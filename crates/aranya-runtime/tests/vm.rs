#![cfg(test)]
#![allow(clippy::panic)]

use std::{assert_matches, borrow::Borrow as _, sync::Arc};

use aranya_crypto::{
    DeviceId, Rng, SigningKey,
    default::{DefaultCipherSuite, DefaultEngine},
    policy::Cmd,
};
use aranya_policy_compiler::Compiler;
use aranya_policy_lang::lang::parse_policy_document;
use aranya_policy_vm::{
    FfiContract, Machine, Module, Struct, TypeContract, Value, ffi::FfiModule as _, ident,
};
use aranya_runtime::{
    Address, ClientError, ClientState, CmdId, Command, NullSink, PolicyError, Prior,
    RuntimeBuffers, mem_spill,
    policy::store::testing::NullStore,
    storage::linear::testing::MemStorageProvider,
    testing::vm::{self, TestPolicyStore},
    vm_action,
    vm_policy::{FLAVORS, FfiSet, VmPolicy, VmPolicyError, VmPolicyStore},
};
use test_log::test;

/// Create a `TestPolicyStore`.
fn new_policy_store() -> TestPolicyStore {
    let [store] = new_policy_stores::<1>();
    store
}

/// Create multiple `TestPolicyStore`s with the same engine.
fn new_policy_stores<const N: usize>() -> [TestPolicyStore; N] {
    core::array::from_fn(|_| {
        let (eng, _) = DefaultEngine::from_entropy(Rng);
        VmPolicyStore::new(NullStore, Arc::new(eng), FfiSet::new())
    })
}

/// Compile and serialize the policy.
fn compile_policy() -> Vec<u8> {
    compile(vm::TEST_POLICY_1)
}

/// Compile and serialize `policy`.
fn compile(policy: &str) -> Vec<u8> {
    let ast = parse_policy_document(policy).unwrap();
    let module = Compiler::new(&ast)
        .flavors(&FLAVORS)
        .allow_test_fail(true)
        .require_publish(false)
        .compile()
        .unwrap();
    module.write_to_vec().expect("can serialize test module")
}

#[test]
fn test_vmpolicy() {
    vm::test_vmpolicy(new_policy_store(), &compile_policy()).unwrap();
}

#[test]
fn test_action_result() {
    vm::test_action_result(new_policy_store(), &compile_policy()).unwrap();
}

#[test]
fn test_query_fact_value() {
    vm::test_query_fact_value(new_policy_store(), &compile_policy()).unwrap();
}

#[test]
fn test_aranya_session() {
    vm::test_aranya_session(new_policy_store(), &compile_policy()).unwrap();
}

#[test]
fn test_effect_metadata() {
    let [store1, store2] = new_policy_stores();
    vm::test_effect_metadata(store1, store2, &compile_policy()).unwrap();
}

fn contract_tester<F: FnOnce(&mut Vec<FfiContract>)>(contract_mutator: F, expect_error: &str) {
    let ast = parse_policy_document(vm::TEST_POLICY_1).unwrap_or_else(|e| panic!("{e}"));
    let module = Compiler::new(&ast)
        .ffi_modules(&[TestFfiEnvelope::SCHEMA])
        .flavors(&FLAVORS)
        .allow_test_fail(true)
        .require_publish(false)
        .compile()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut machine = Machine::from_module(module).expect("module conversion failed");
    contract_mutator(machine.ffis.as_mut().unwrap());
    let (eng, _) = DefaultEngine::<Rng, DefaultCipherSuite>::from_entropy(Rng);
    let r = VmPolicy::new(machine, eng, vec![Arc::new(TestFfiEnvelope)]);
    let Err(VmPolicyError::ContractValidation(got_error)) = r else {
        panic!("Did not get Contract Validation error")
    };
    assert_eq!(
        got_error.to_string(),
        format!("Contract Validation Error: {expect_error}")
    );
}

#[test]
fn test_ffi_missing() {
    contract_tester(Vec::clear, "Module has 0 FFI modules but VM expects 1");
}

#[test]
fn test_ffi_mismatch() {
    contract_tester(
        |c| c[0].name = ident!("fake"),
        "FFI module `fake`, VM expected `envelope`",
    );
}

#[test]
fn test_ffi_function_missing() {
    contract_tester(
        |c| c[0].functions.clear(),
        "FFI module `envelope` has 0 functions but VM expects 3",
    );
}

#[test]
fn test_ffi_function_args_wrong_name() {
    contract_tester(
        |c| c[0].functions[0].args[0].name = ident!("blah"),
        "FFI module `envelope`, function `do_seal` arg `blah`, VM expected `payload`",
    );
}

#[test]
fn test_ffi_function_args_wrong_type() {
    contract_tester(
        |c| c[0].functions[0].args[0].vtype = TypeContract::Bool,
        "FFI module `envelope`, function `do_seal` arg `payload`, type Bool but VM expected Bytes",
    );
}

#[test]
fn test_ffi_function_return_wrong_type() {
    contract_tester(
        |c| c[0].functions[0].return_type = TypeContract::Bool,
        "FFI module `envelope`, function `do_seal` return type Bool but VM expected Struct(\"Envelope\")",
    );
}

#[test]
fn test_ffi_struct_wrong_count() {
    contract_tester(
        |c| c[0].structs.clear(),
        "FFI module `envelope` has 0 structs but VM expects 1",
    );
}

#[test]
fn test_ffi_struct_wrong_name() {
    contract_tester(
        |c| c[0].structs[0].name = ident!("Fail"),
        "FFI module `envelope`, `struct Fail`, VM expected `struct Envelope`",
    );
}

#[test]
fn test_ffi_struct_wrong_field_count() {
    contract_tester(
        |c| c[0].structs[0].fields.clear(),
        "FFI module `envelope`, `struct Envelope` has 0 fields but VM expects 4",
    );
}

#[test]
fn test_ffi_struct_wrong_field_name() {
    contract_tester(
        |c| c[0].structs[0].fields[0].name = ident!("fail"),
        "FFI module `envelope`, `struct Envelope` field `fail`, VM expected `parent_id`",
    );
}

#[test]
fn test_ffi_struct_wrong_field_type() {
    contract_tester(
        |c| c[0].structs[0].fields[0].vtype = TypeContract::Bool,
        "FFI module `envelope`, `struct Envelope` field `parent_id`, type Bool but VM expected Id",
    );
}

#[test]
fn test_ffi_enum_wrong_count() {
    contract_tester(
        |c| c[0].enums.clear(),
        "FFI module `envelope` has 0 enums but VM expects 1",
    );
}

#[test]
fn test_ffi_enum_wrong_name() {
    contract_tester(
        |c| c[0].enums[0].name = ident!("Fail"),
        "FFI module `envelope`, `enum Fail`, VM expected `enum TestEnum`",
    );
}

#[test]
fn test_ffi_enum_wrong_variant_count() {
    contract_tester(
        |c| c[0].enums[0].variants.clear(),
        "FFI module `envelope`, `enum TestEnum` has 0 variants but VM expects 3",
    );
}

#[test]
fn test_ffi_enum_wrong_variant_name() {
    contract_tester(
        |c| c[0].enums[0].variants[0] = ident!("Blonk"),
        "FFI module `envelope`, `enum TestEnum` has variant `Blonk` but VM expected `True`",
    );
}

mod ffi {
    use core::convert::Infallible;

    use aranya_crypto::{CmdId, DeviceId};
    use aranya_policy_vm::{
        CommandContext, MachineError,
        ffi::{Valuable, ffi},
    };

    pub struct TestFfiEnvelope;

    #[derive(Valuable)]
    struct Envelope {
        // The parent command ID.
        parent_id: CmdId,
        // The author's device ID.
        author_id: DeviceId,
        // Uniquely identifies the command.
        command_id: CmdId,
        // The signature over the command and its contextual
        // bindings.
        signature: Vec<u8>,
    }

    // This exists only for FFI contract testing purposes
    #[derive(Valuable)]
    enum TestEnum {
        True,
        False,
        FileNotFound,
    }

    #[ffi(module = "envelope")]
    impl TestFfiEnvelope {
        #[ffi_export(def = "function do_seal(payload: bytes) struct Envelope")]
        fn seal<CE>(
            &self,
            _ctx: &CommandContext,
            _eng: &CE,
            _payload: Vec<u8>,
        ) -> Result<Envelope, MachineError> {
            unimplemented!()
        }

        #[ffi_export(
            def = "function do_open(payload: bytes, envelope_input: struct Envelope) unit"
        )]
        fn open<CE>(
            &self,
            _ctx: &CommandContext,
            _eng: &CE,
            _payload: Vec<u8>,
            _envelope_input: Envelope,
        ) -> Result<(), Infallible> {
            unimplemented!()
        }

        #[ffi_export(def = "function make_enum() enum TestEnum")]
        fn make_enum<CE>(&self, _ctx: &CommandContext, _eng: &CE) -> Result<TestEnum, Infallible> {
            unimplemented!()
        }
    }
}
use ffi::TestFfiEnvelope;

#[cfg(feature = "libc")]
#[test]
fn test_add_policy_after_restart() {
    use aranya_runtime::policy::{PolicyStore as _, store::libc::FileStore};

    let dir = tempfile::tempdir().unwrap();
    let policy = compile_policy();
    let (eng, _) = DefaultEngine::<Rng, DefaultCipherSuite>::from_entropy(Rng);
    let eng = Arc::new(eng);

    // Before restart: adding the same policy twice is fine.
    let mut store = VmPolicyStore::new(
        FileStore::new(dir.path()).unwrap(),
        Arc::clone(&eng),
        FfiSet::new(),
    );
    let id = store.add_policy(&policy).expect("first add");
    assert_eq!(store.add_policy(&policy).expect("second add"), id);
    drop(store);

    // After restart: same directory, fresh in-memory state.
    let mut store = VmPolicyStore::new(
        FileStore::new(dir.path()).unwrap(),
        Arc::clone(&eng),
        FfiSet::new(),
    );
    assert_eq!(store.add_policy(&policy).expect("add after restart"), id);
}

/// A `get_key` which exits early must not yield a key, even if a value which
/// looks like one was already on the stack.
#[test]
fn test_get_key_abnormal_exit() {
    const POLICY: &str = r#"---
policy-version: 2
---

```policy
base[init] BaseInit {
    fields {
        key: bytes
    }
    get_key(this, _dev: id) option[bytes] {
        return Some(this.key)
    }
}

command Init with BaseInit {
    fields {
        nonce: int,
    }
    policy() {
        finish {}
    }
}

action[init] initialize(nonce: int, key: bytes) {
    publish Init {
        key: key,
        nonce: nonce,
    }
}

function first(a: option[bytes], _b: bool) option[bytes] {
    return a
}

function fail_if(fail: bool) bool {
    if fail {
        return test_fail()
    }
    return false
}

base[basic] BaseSelfKeyed {
    fields {
        key: bytes,
        fail: bool,
    }
    get_key(this, _dev: id) option[bytes] {
        return first(Some(this.key), fail_if(this.fail))
    }
}

command SelfKeyed with BaseSelfKeyed {
    attributes {
        priority: 0,
    }
    fields {}
    policy() {
        finish {}
    }
}
```
"#;

    /// Mirrors the wire format of a command's data.
    #[derive(serde::Serialize)]
    struct WireData<'a> {
        author_id: DeviceId,
        kind: aranya_policy_vm::Identifier,
        serialized_fields: &'a [u8],
        signature: &'a [u8],
    }

    struct SignedCommand {
        id: CmdId,
        parent: Address,
        data: Vec<u8>,
    }

    impl Command for SignedCommand {
        fn id(&self) -> CmdId {
            self.id
        }
        fn parent(&self) -> Prior<Address> {
            Prior::Single(self.parent)
        }
        fn policy(&self) -> Option<&[u8]> {
            None
        }
        fn bytes(&self) -> &[u8] {
            &self.data
        }
    }

    let policy = compile(POLICY);
    let machine = Machine::from_module(Module::read_from_slice(&policy).unwrap()).unwrap();
    let (seal_ctx, key) = vm::random_seal_ctx();
    let mut cs = ClientState::new(
        new_policy_store(),
        MemStorageProvider::default(),
        Some(seal_ctx),
    );
    let graph_id = cs
        .new_graph(&policy, vm_action!(initialize(0, key)), &mut NullSink)
        .unwrap();
    let parent = cs.head_address(graph_id).unwrap();

    // Signed by a key which the graph has never seen.
    let sk = SigningKey::<DefaultCipherSuite>::new(Rng);
    let vk = postcard::to_allocvec(&sk.public().unwrap()).unwrap();
    let mut add = |fail: bool| {
        let payload = machine
            .serialize_struct(&Struct::new(
                ident!("SelfKeyed"),
                [
                    (ident!("key"), Value::Bytes(vk.clone())),
                    (ident!("fail"), Value::Bool(fail)),
                ],
            ))
            .unwrap();
        let (signature, id) = sk
            .sign_cmd(Cmd::Basic {
                name: "SelfKeyed",
                parent_id: &parent.id,
                data: &payload,
            })
            .unwrap();
        let data = postcard::to_allocvec(&WireData {
            author_id: DeviceId::default(),
            kind: ident!("SelfKeyed"),
            serialized_fields: &payload,
            signature: signature.to_bytes().borrow(),
        })
        .unwrap();
        let mut trx = cs.transaction(graph_id);
        cs.add_commands(
            &mut trx,
            &mut NullSink,
            &[SignedCommand { id, parent, data }],
            &mut RuntimeBuffers::new(),
            mem_spill,
        )
    };

    assert_matches!(add(true), Err(ClientError::PolicyError(PolicyError::Panic)));
    // The same command is fine when `get_key` returns normally.
    assert_eq!(add(false).unwrap(), 1);
}
