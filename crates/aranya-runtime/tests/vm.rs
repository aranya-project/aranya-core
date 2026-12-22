#![cfg(test)]
#![allow(clippy::panic)]

use std::{
    assert_matches, cell::RefCell, collections::BTreeMap, convert::Infallible, rc::Rc, sync::Arc,
};

use aranya_crypto::{
    PolicyId, Rng,
    default::{DefaultCipherSuite, DefaultEngine},
};
use aranya_policy_compiler::Compiler;
use aranya_policy_lang::lang::parse_policy_document;
use aranya_policy_vm::{FfiContract, Machine, TypeContract, ffi::FfiModule as _, ident};
use aranya_runtime::{
    Address, ClientError, ClientState, CmdId, Command, NullSink, PolicyError, PolicyStore as _,
    PolicyStoreError, Prior, RuntimeBuffers, Segment as _, Storage as _, StorageProvider as _,
    TraversalBuffer, mem_spill,
    policy::store::{ByteStore, testing::NullStore},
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
    let ast = parse_policy_document(vm::TEST_POLICY_1).unwrap();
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
    use aranya_runtime::policy::store::libc::FileStore;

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

/// A byte store whose contents can be inspected while it is in use.
#[derive(Clone, Default)]
struct SharedStore(Rc<RefCell<BTreeMap<PolicyId, Vec<u8>>>>);

impl SharedStore {
    fn ids(&self) -> Vec<PolicyId> {
        self.0.borrow().keys().copied().collect()
    }

    fn policy_store(&self) -> VmPolicyStore<Self, Arc<DefaultEngine>> {
        let (eng, _) = DefaultEngine::from_entropy(Rng);
        VmPolicyStore::new(self.clone(), Arc::new(eng), FfiSet::new())
    }
}

impl ByteStore for SharedStore {
    type Error = Infallible;

    fn get(&self, id: PolicyId) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.0.borrow().get(&id).cloned())
    }

    fn put(&mut self, id: PolicyId, bytes: &[u8]) -> Result<(), Self::Error> {
        self.0.borrow_mut().insert(id, bytes.to_vec());
        Ok(())
    }
}

#[test]
fn test_add_invalid_policy_not_stored() {
    let bytes = SharedStore::default();
    let mut store = bytes.policy_store();
    assert_matches!(
        store.add_policy(b"not a policy"),
        Err(PolicyStoreError::InvalidPolicy)
    );
    assert_eq!(bytes.ids(), []);
}

/// The policy in a received init command is untrusted until the command has
/// been opened, so it must not be stored or cached before then.
#[test]
fn test_init_policy_stored_only_after_open() {
    struct ReceivedInit {
        id: CmdId,
        policy: Vec<u8>,
        data: Vec<u8>,
    }

    impl Command for ReceivedInit {
        fn id(&self) -> CmdId {
            self.id
        }
        fn parent(&self) -> Prior<Address> {
            Prior::None
        }
        fn policy(&self) -> Option<&[u8]> {
            Some(&self.policy)
        }
        fn bytes(&self) -> &[u8] {
            &self.data
        }
    }

    let policy = compile_policy();
    let policy_id = new_policy_store().add_policy(&policy).unwrap();
    let (seal_ctx, key) = vm::random_seal_ctx();
    let mut creator = ClientState::new(
        new_policy_store(),
        MemStorageProvider::default(),
        Some(seal_ctx),
    );
    let graph_id = creator
        .new_graph(&policy, vm_action!(initialize(0, key)), &mut NullSink)
        .unwrap();

    // Read the genuine init command out of the creator's storage.
    let (id, data) = {
        let head = creator.head_address(graph_id).unwrap();
        let storage = creator.provider().get_storage(graph_id).unwrap();
        let location = storage
            .get_location(head, &mut TraversalBuffer::new())
            .unwrap()
            .unwrap();
        let segment = storage.get_segment(location).unwrap();
        let command = segment.get_command(location).unwrap();
        (command.id(), command.bytes().to_vec())
    };

    let bytes = SharedStore::default();
    let mut store = bytes.policy_store();
    let mut receive = |data: Vec<u8>| {
        // Pass the store by reference, to also cover the forwarding impl.
        let mut joiner = ClientState::new(&mut store, MemStorageProvider::default(), None);
        let mut trx = joiner.transaction(graph_id);
        let command = ReceivedInit {
            id,
            policy: policy.clone(),
            data,
        };
        let result = joiner.add_commands(
            &mut trx,
            &mut NullSink,
            &[command],
            &mut RuntimeBuffers::new(),
            mem_spill,
        );
        (result, store.get_policy(policy_id).err())
    };

    // The signature is the last field, so this makes it invalid.
    let mut forged = data.clone();
    *forged.last_mut().unwrap() ^= 1;
    let (result, lookup) = receive(forged);
    assert_matches!(result, Err(ClientError::PolicyError(PolicyError::Panic)));
    assert_eq!(bytes.ids(), []);
    assert_matches!(lookup, Some(PolicyStoreError::UnknownPolicy));

    let (result, lookup) = receive(data);
    assert_eq!(result.unwrap(), 1);
    assert_eq!(bytes.ids(), [policy_id]);
    assert_matches!(lookup, None);
}
