#![cfg(test)]
#![allow(clippy::unwrap_used)]

mod bits;

use std::{collections::BTreeMap, iter};

use aranya_crypto::{BaseId, DeviceId, policy::CmdId};
use aranya_policy_ast::Version;
use aranya_policy_compiler::Compiler;
use aranya_policy_lang::lang::parse_policy_str;
use aranya_policy_vm::{
    ActionContext, CommandContext, ConstStruct, ConstValue, ExitReason, FactValue, Field,
    Identifier, KVPair, Machine, MachineError, MachineErrorType, MachineIO, MachineStack, Module,
    PolicyContext, RunState, Stack as _, Struct, StructDef, Value, ident, text,
};
use bits::{policies::*, testio::*};
use ciborium as cbor;
use itertools::Itertools as _;

#[track_caller]
fn parse(text: &str) -> aranya_policy_ast::Policy {
    let text = text.trim_start_matches('\n').to_owned()
        + "\n\nbase[null] StubBase { get_key(_dev: id) option[bytes] { return None } }";
    parse_policy_str(&text, Version::V2).unwrap()
}

// Helper function which parses and compiles policy expecting success.
#[track_caller]
fn compile(text: &str) -> Machine {
    let policy = parse(text);
    let module = Compiler::new(&policy)
        .ffi_modules(TestIO::FFI_SCHEMAS)
        .allow_test_fail(true)
        .require_publish(false)
        .compile()
        .unwrap();
    Machine::from_module(module).unwrap()
}

fn dummy_ctx_action(name: Identifier) -> CommandContext {
    CommandContext::Action(ActionContext {
        name,
        head_id: CmdId::default(),
    })
}

fn dummy_ctx_policy(name: Identifier) -> CommandContext {
    CommandContext::Policy(PolicyContext {
        name,
        id: CmdId::default(),
        author: DeviceId::default(),
        version: BaseId::default(),
    })
}

fn null_envelope() -> Struct {
    Struct {
        name: ident!("NullEnvelope"),
        fields: BTreeMap::new(),
    }
}

macro_rules! vm_struct {
    ($ident:ident { $( $field:ident : $val:expr ),* $(,)? }) => {
        Struct {
            name: ident!(stringify!($ident)),
            fields: [ $(
                (ident!(stringify!($field)), Value::from($val))
            ),* ].into()
        }
    };
}

// Data types

#[test]
fn test_bytes() -> anyhow::Result<()> {
    let text = r#"
        command Foo with StubBase {
            fields {
                id_field: id,
                x: bytes,
            }
            policy() {}
        }

        action[null] foo(id_input: id, x: bytes) {
            publish Foo{id_field: id_input, x}
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);
    {
        let name = ident!("foo");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);

        call_action(
            &mut rs,
            &mut published,
            name,
            [Value::Id(BaseId::default()), Value::Bytes(vec![0, 255, 42])],
        )?
        .success();
    }

    assert_eq!(
        published,
        [vm_struct!(Foo {
            id_field: BaseId::default(),
            x: vec![0, 255, 42],
        })]
    );

    Ok(())
}

#[test]
fn test_structs() -> anyhow::Result<()> {
    let text = r#"
        struct Bar {
            x: int
        }

        command Foo with StubBase {
            fields {
                id_field: id,
                bar: struct Bar,
            }
            policy() {}
        }

        action[null] foo(id_input: id, x: int) {
            publish Foo{
                id_field: id_input,
                bar: Bar { x },
            }
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);

    assert_eq!(
        machine.struct_defs.get(&ident!("Bar")),
        Some(&StructDef {
            name: ident!("Bar"),
            items: vec![Field {
                name: ident!("x"),
                vtype: aranya_policy_module::TypeKind::Int,
            }]
        })
    );

    {
        let name = ident!("foo");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        call_action(
            &mut rs,
            &mut published,
            name,
            [Value::Id(BaseId::default()), Value::Int(3)],
        )?
        .success();
    }

    assert_eq!(
        published,
        [vm_struct!(Foo {
            bar: vm_struct!(Bar { x: 3 }),
            id_field: BaseId::default(),
        })]
    );

    Ok(())
}

// Basic entry points - action, policy (TODO: recall)

#[test]
fn test_action() -> anyhow::Result<()> {
    let name = ident!("foo");
    let machine = compile(TEST_POLICY_1);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());

    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, [Value::from(3)])?.success();

    assert_eq!(published, [vm_struct!(Foo { a: 3, b: 4 })]);

    Ok(())
}

#[test]
fn test_action_wrong_args() -> anyhow::Result<()> {
    let name = ident!("foo");
    let mut machine = compile(TEST_POLICY_1);
    let ctx = dummy_ctx_action(name.clone());

    // wrong number of args
    {
        let mut io = TestIO::new();

        let err = machine
            .call_action(
                name.clone(),
                [Value::from(text!("3")), Value::from(false)],
                &mut io,
                ctx.clone(),
            )
            .unwrap_err()
            .err_type;
        assert_eq!(
            err,
            MachineErrorType::Unknown(String::from(
                "action `foo` expects 1 argument(s), but was called with 2"
            ))
        );
    }

    // invalid type
    {
        let mut io = TestIO::new();

        let err = machine
            .call_action(name, [Value::from(text!("3"))], &mut io, ctx)
            .unwrap_err()
            .err_type;
        assert_eq!(
            err,
            MachineErrorType::invalid_type("int", "string", "invalid function argument")
        );
    }

    Ok(())
}

#[test]
fn test_action_call_action() -> anyhow::Result<()> {
    let machine = compile(TEST_POLICY_1);
    let mut io = TestIO::new();
    let mut published = Vec::new();

    let action_name = ident!("bar");
    let ctx = dummy_ctx_action(action_name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, action_name, Vec::<i64>::new())?.success();

    assert_eq!(
        published,
        [
            vm_struct!(Foo { a: 4, b: 4 }),
            vm_struct!(Foo { a: 3, b: 4 })
        ]
    );

    Ok(())
}

#[test]
fn test_action_call_expression() -> anyhow::Result<()> {
    // An action call is an expression, so `outer` can propagate `inner`'s result.
    let machine = compile(
        r#"
        action[null] inner() result[unit, string] {
            return Err("inner fail")
        }

        action[null] outer() result[unit, string] {
            return action inner()
        }
    "#,
    );

    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(ident!("outer"));
    let mut rs = machine.create_run_state(&mut io, ctx);
    rs.call_action(ident!("outer"), iter::empty::<Value>())?
        .success();
    assert_eq!(
        rs.stack.pop_value()?,
        Value::Result(Err(Box::new(Value::String(text!("inner fail")))))
    );

    Ok(())
}

#[test]
fn test_command_policy() -> anyhow::Result<()> {
    let name = ident!("Foo");
    let mut machine = compile(TEST_POLICY_1);
    let ctx = dummy_ctx_policy(name.clone());
    let mut io = TestIO::new();

    let this_data = Struct {
        name,
        fields: vec![(ident!("a"), Value::Int(3)), (ident!("b"), Value::Int(4))]
            .into_iter()
            .collect(),
    };
    machine
        .call_command_policy(this_data, null_envelope(), &mut io, ctx)
        .expect("Could not call command policy")
        .success();

    println!("effects: {:?}", io.effect_stack);

    Ok(())
}

#[test]
fn test_command_invalid_this() {
    let mut machine = compile(TEST_POLICY_1);

    let name = ident!("Foo");
    let ctx = dummy_ctx_policy(name.clone());

    // invalid field count
    {
        let mut io = TestIO::new();
        let this_data = Struct {
            name: name.clone(),
            fields: vec![(ident!("b"), Value::Int(4))].into_iter().collect(),
        };
        let err = machine
            .call_command_policy(this_data, null_envelope(), &mut io, ctx.clone())
            .unwrap_err()
            .err_type;
        assert_eq!(
            err,
            MachineErrorType::Unknown(String::from(
                "command `Foo` expects 2 field(s), but `this` contains 1"
            ))
        );
    }

    // invalid field name
    {
        let mut io = TestIO::new();
        let this_data = Struct {
            name: name.clone(),
            fields: vec![(ident!("aaa"), Value::Int(3)), (ident!("b"), Value::Int(4))]
                .into_iter()
                .collect(),
        };
        let err = machine
            .call_command_policy(this_data, null_envelope(), &mut io, ctx.clone())
            .unwrap_err()
            .err_type;
        assert_eq!(err, MachineErrorType::InvalidStructMember(ident!("aaa")));
    }

    // invalid type
    {
        let mut io = TestIO::new();
        let this_data = Struct {
            name,
            fields: vec![
                (ident!("a"), Value::Int(3)),
                (ident!("b"), Value::Bool(false)),
            ]
            .into_iter()
            .collect(),
        };
        let err = machine
            .call_command_policy(this_data, null_envelope(), &mut io, ctx)
            .unwrap_err()
            .err_type;
        assert_eq!(
            err,
            MachineErrorType::invalid_type("int", "bool", "invalid function argument")
        );
    }
}

// Fact manipulation

#[test]
fn test_fact_create_delete() -> anyhow::Result<()> {
    let mut machine = compile(TEST_POLICY_2);
    let mut io = TestIO::new();

    // We have to scope the RunState so that it and its mutable
    // reference to IO is dropped before we inspect the IO struct.
    {
        let name = ident!("Set");
        let ctx = dummy_ctx_policy(name.clone());
        let self_struct = Struct::new(name, [(KVPair::new_int(ident!("a"), 3))]);
        machine
            .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
            .success();
    }

    let fk = (ident!("Foo"), vec![]);
    let fv = vec![FactValue::new(ident!("x"), Value::Int(3))];
    assert_eq!(io.facts[&fk], fv);

    {
        let name = ident!("Clear");
        let ctx = dummy_ctx_policy(name.clone());
        let self_struct = Struct::new(name, &[]);
        machine
            .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
            .success();
    }

    assert_eq!(io.facts.get(&fk), None);

    Ok(())
}

#[test]
fn test_fact_query() -> anyhow::Result<()> {
    let mut machine = compile(TEST_POLICY_2);
    let mut io = TestIO::new();

    {
        let name = ident!("Set");
        let ctx = dummy_ctx_policy(name.clone());
        let self_struct = Struct::new(name, [KVPair::new_int(ident!("a"), 3)]);
        machine
            .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
            .success();

        let name = ident!("Increment");
        let ctx = dummy_ctx_policy(name.clone());
        let self_struct = Struct::new(name, &[]);
        machine
            .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
            .success();
    }

    let fk = (ident!("Foo"), vec![]);
    let fv = vec![FactValue::new(ident!("x"), Value::Int(4))];
    assert_eq!(io.facts[&fk], fv);

    Ok(())
}

#[test]
fn test_invalid_update() -> anyhow::Result<()> {
    fn run(initial_value: i64) -> anyhow::Result<ExitReason> {
        let mut machine = compile(POLICY_TEST_UPDATE);
        let mut io = TestIO::new();

        let exit = {
            let name = ident!("Set");
            let ctx = dummy_ctx_policy(name.clone());
            let self_struct = Struct::new(name, [KVPair::new_int(ident!("a"), initial_value)]);
            machine
                .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
                .success();

            let name = ident!("Increment");
            let ctx = dummy_ctx_policy(name.clone());
            let self_struct = Struct::new(name, &[]);
            machine.call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
        };

        let fk = (ident!("Foo"), vec![]);
        let fv = vec![FactValue::new(ident!("x"), Value::Int(initial_value + 1))];
        assert_eq!(io.facts[&fk], fv);

        Ok(exit)
    }

    // Incrementing from '0' is valid
    assert_eq!(run(0).unwrap(), ExitReason::Normal);

    // Incrementing from a value other than '0' is invalid
    let err = run(10).unwrap_err().downcast::<MachineError>()?;
    assert_eq!(err.err_type, MachineErrorType::InvalidFact(ident!("Foo")));

    Ok(())
}

#[test]
fn test_fact_exists() -> anyhow::Result<()> {
    let text = r#"
    enum Bool {
        True,
        False
    }

    fact Foo[] => {x: int}
    fact Bar[i: int] => {s: string, b: enum Bool}

    command setup with StubBase {
        fields {}
        policy() {
            finish {
                create Foo[] => {x: 3}
                create Bar[i: 1] => {s: "abc", b: Bool::True}
            }
        }
    }

    action[null] testExists() {
        check exists Foo[] => {x: 3} else test_fail()
        check exists Foo[] else test_fail()
        check exists Bar[i: 1] => {s: "abc", b: Bool::True} else test_fail()

        check exists Foo[] => {x: ?} else test_fail()
        check exists Bar[i: ?] => {s: ?, b: Bool::True} else test_fail()

        // Not-exists

        // no fact with such values
        check !exists Bar[i:0] => {s:"ab", b:Bool::True} else test_fail()
        check !exists Bar[i:1] => {s:"", b:Bool::True} else test_fail()
        check !exists Bar[i: ?]=>{s: "ab", b: ?} else test_fail()
    }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);
    {
        let name = ident!("setup");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    {
        let name = ident!("testExists");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        call_action(&mut rs, &mut published, name, iter::empty::<Value>())?.success();
    }

    Ok(())
}

#[test]
fn test_counting() -> anyhow::Result<()> {
    let text = r#"
        fact Foo[i: int]=>{}

        command Setup with StubBase {
            policy() {
                finish {
                    create Foo[i:1]=>{}
                    create Foo[i:2]=>{}
                    create Foo[i:3]=>{}
                }
            }
        }

        command TestUpTo with StubBase {
            policy() {
                let count_one = count_up_to 1 Foo[i:?]
                check count_one == 1 else test_fail()
                let count_two = count_up_to 2 Foo[i:?]
                check count_two == 2 else test_fail()
                let count_all = count_up_to 10 Foo[i:?]
                check count_all == 3 else test_fail()
                let count_max = count_up_to 9223372036854775807 Foo[i:?]
                check count_max == 3 else test_fail()
                finish {}
            }
        }

        command TestAtLeast with StubBase {
            policy() {
                check at_least 1 Foo[i:?] else test_fail()
                check at_least 3 Foo[i:?] else test_fail()
                check at_least 4 Foo[i:?] == false else test_fail()
                finish {}
            }
        }

        command TestAtMost with StubBase {
            policy() {
                check at_most 1 Foo[i:?] == false else test_fail()
                check at_most 3 Foo[i:?] else test_fail()
                check at_most 4 Foo[i:?] else test_fail()
                finish {}
            }
        }

        command TestExactly with StubBase {
            policy() {
                check exactly 1 Foo[i:?] == false else test_fail()
                check exactly 3 Foo[i:?] else test_fail()
                check exactly 4 Foo[i:?] == false else test_fail()
                finish {}
            }
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    {
        let name = ident!("Setup");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    println!("TestUpTo...");
    {
        let name = ident!("TestUpTo");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    println!("TestAtLeast...");
    {
        let name = ident!("TestAtLeast");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    println!("TestAtMost...");
    {
        let name = ident!("TestAtMost");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    println!("TestExactly...");
    {
        let name = ident!("TestExactly");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    Ok(())
}

#[test]
fn test_fact_function_return() -> anyhow::Result<()> {
    let text = r#"
        fact Foo[a: int]=>{b: int}

        effect Result {
            x: struct Foo
        }

        // This tests the implicitly defined struct as a return type
        function get_foo(a: int) struct Foo {
            let foo = query Foo[a]=>{b: ?} or test_fail()

            return foo
        }

        // Set creates the fact
        command Set with StubBase {
            fields {
                a: int,
                x: int,
            }


            policy(this) {
                finish {
                    create Foo[a: this.a]=>{b: this.x}
                }
            }
        }

        // Emit emmits the fact query from the function
        command Emit with StubBase {
            fields {
                a: int
            }


            policy(this) {
                let x = get_foo(this.a)
                finish {
                    emit Result { x }
                }
            }
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    let a = Value::Int(1);

    // Create fact through Set
    {
        let name = ident!("Set");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(
            name,
            [
                KVPair::new(ident!("a"), a.clone()),
                KVPair::new(ident!("x"), Value::Int(2)),
            ],
        );
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    // Emit fact
    {
        let cmd_name = ident!("Emit");
        let ctx = dummy_ctx_policy(cmd_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(cmd_name, [KVPair::new(ident!("a"), a)]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }

    assert_eq!(
        io.effect_stack[0],
        (
            ident!("Result"),
            vec![KVPair::new(
                ident!("x"),
                Value::Struct(Struct {
                    name: ident!("Foo"),
                    fields: {
                        let mut test_struct_map = BTreeMap::new();
                        test_struct_map.insert(ident!("a"), Value::Int(1));
                        test_struct_map.insert(ident!("b"), Value::Int(2));
                        test_struct_map
                    }
                })
            ),]
        )
    );

    Ok(())
}

#[test]
fn test_query_partial_key() -> anyhow::Result<()> {
    let text = r#"
        fact Foo[i: int, j: int]=>{x: int, s: string}

        command Setup with StubBase {
            fields {}
            policy() {
                finish {
                    create Foo[i: 1, j: 1]=>{x: 1, s: "a"}
                    create Foo[i: 2, j: 1]=>{x: 3, s: "b" }
                }
            }
        }

        action[null] test_query() {
            let f = query Foo[i: 1, j: ?] or test_fail()
            check f.x == 1 else test_fail()
            let f2 = query Foo[i: ?, j: ?] or test_fail()
            check f2.x == 1 else test_fail()
            let f3 = query Foo[i:2, j:?] or test_fail()
            check f3.x == 3 else test_fail()

            // bind value
            let f4 = query Foo[i: 2, j: 1]=>{x: 3, s: ?} or test_fail()
            check f4.x == 3 else test_fail()
            // bind key and value
            let f5 = query Foo[i: ?, j: ?]=>{x: 3, s: ?} or test_fail()
            check f5.x == 3 else test_fail()
        }

        action[null] test_exists() {
            check exists Foo[i:1, j:?] else test_fail()
            check exists Foo[i:-1, j:?] == false else test_fail()
            check !exists Foo[i:1, j:?] => {x:-1, s:?} else test_fail()
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    {
        let cmd_name = ident!("Setup");
        let this_data = Struct {
            name: cmd_name.clone(),
            fields: [].into(),
        };

        let ctx = dummy_ctx_policy(cmd_name);
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
    }

    {
        let action_name = ident!("test_query");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    {
        let action_name = ident!("test_exists");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    Ok(())
}

#[test]
fn test_query_enum_keys() -> anyhow::Result<()> {
    let text = r#"
        enum Foo { A, B }
        fact Bar[i: enum Foo] => {x: enum Foo}

        command Setup with StubBase {
            fields {}
            policy() {
                finish {
                    create Bar[i: Foo::A] => {x: Foo::A}
                    create Bar[i: Foo::B] => {x: Foo::B}
                }
            }
        }

        action[null] test_query() {
            let f = query Bar[i:Foo::A] => {x: ?} or test_fail()
            check f.x == Foo::A else test_fail()
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    {
        let cmd_name = ident!("Setup");
        let this_data = Struct {
            name: cmd_name.clone(),
            fields: [].into(),
        };

        let ctx = dummy_ctx_policy(cmd_name);
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
    }

    {
        let action_name = ident!("test_query");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    Ok(())
}

// Language features

#[test]
fn test_not_operator() -> anyhow::Result<()> {
    let text = r#"
        action[null] test() {
            check !false else test_fail()
        }
    "#;

    let name = ident!("test");
    let ctx = dummy_ctx_action(name.clone());
    let mut io = TestIO::new();
    let machine = compile(text);
    let mut rs = machine.create_run_state(&mut io, ctx);
    rs.call_action(name, iter::empty::<Value>())?.success();

    Ok(())
}

#[test]
fn test_if_true() -> anyhow::Result<()> {
    let text = r#"
        action[null] foo(x: bool) {
            if x == true {
                check false else test_fail()
            }
        }
    "#;

    let name = ident!("foo");
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);
    let mut rs = machine.create_run_state(&mut io, ctx);

    let result = rs.call_action(name.clone(), [true])?;
    assert_eq!(result, ExitReason::Panic);
    assert!(rs.stack.is_empty());

    let result = rs.call_action(name, [false])?;
    assert_eq!(result, ExitReason::Normal);
    assert!(rs.stack.is_empty());

    Ok(())
}

#[test]
fn test_if_branches() -> anyhow::Result<()> {
    let text = r#"
        command Result with StubBase {
            fields {
                s: string
            }
            policy() {}
        }

        action[null] foo(x: int) {
            if x == 0 {
                check true else test_fail()
                publish Result { s: "0" }
                check true else test_fail()
            } else if x == 1 {
                publish Result { s: "1" }
            } else if x == 2 {
                check true else test_fail()
                publish Result { s: "2" }
            } else {
                publish Result { s: "3" }
                check true else test_fail()
            }
        }
    "#;

    let name = ident!("foo");
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);

    for i in 0i64..4 {
        let mut io = TestIO::new();
        let mut published = Vec::new();
        let mut rs = machine.create_run_state(&mut io, ctx.clone());
        call_action(&mut rs, &mut published, name.clone(), [i])?.success();
        drop(rs);

        let s = Value::String(i.to_string().try_into().unwrap());
        assert_eq!(published, [vm_struct!(Result { s: s })]);
    }

    Ok(())
}

#[test]
fn test_match_first() -> anyhow::Result<()> {
    let name = ident!("foo");
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(POLICY_MATCH);
    let mut rs = machine.create_run_state(&mut io, ctx);

    call_action(&mut rs, &mut published, name, [5])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 5 })]);

    Ok(())
}

#[test]
fn test_match_second() -> anyhow::Result<()> {
    let name = ident!("foo");
    let machine = compile(POLICY_MATCH);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());

    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, [6])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 6 })]);

    Ok(())
}

#[test]
fn test_match_default_2() -> anyhow::Result<()> {
    let name = ident!("foo");
    let machine = compile(POLICY_MATCH);
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());

    let mut rs = machine.create_run_state(&mut io, ctx);
    let mut published = Vec::new();
    call_action(&mut rs, &mut published, name, [100])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 100 + 1 })]);

    Ok(())
}

#[test]
fn test_match_alternation() -> anyhow::Result<()> {
    let policy_str = r#"
        command Result with StubBase {
            fields {
                x: int
            }
            policy() {}
        }

        action[null] foo(x: int) {
            match x {
                0 | 1 => {
                    check false else test_fail()
                }
                5 | 6 | 7 => {
                    publish Result { x }
                }
                _ => {}
            }
        }
    "#;
    let machine = compile(policy_str);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let action_name = ident!("foo");
    let ctx = dummy_ctx_action(action_name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, action_name, [Value::Int(6)])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 6 })]);
    Ok(())
}

#[test]
fn test_match_default() -> anyhow::Result<()> {
    let policy_str = r#"
        command Result with StubBase {
            fields {
                x: int
            }
            policy() {}
        }

        action[null] foo(x: int) {
            match x {
                5 => {
                    publish Result { x }
                }
                _ => {
                    publish Result { x: 0 }
                }
            }
        }
    "#;
    let name = ident!("foo");
    let machine = compile(policy_str);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, [Value::Int(6)])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 0 })]);

    Ok(())
}

#[test]
fn test_match_return() -> anyhow::Result<()> {
    let text = r#"
        action[null] foo(val: int) {
            check val == bar() else test_fail()
        }

        function bar() int {
            match 0 {
                0 => { return 42 }
                _ => { return 0 }
            }
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);
    let name = ident!("foo");
    let ctx = dummy_ctx_action(name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    rs.call_action(name, [42])?.success();

    Ok(())
}

#[test]
fn test_match_expression() -> anyhow::Result<()> {
    let text = r#"
        command F with StubBase {
            fields { x: int }
            policy() {}
        }
        action[null] foo(x: int) {
            let y = match x {
                0 => { :1 }
                _ => { :0 }
            }
            publish F { x: y }
        }
    "#;
    let machine = compile(text);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let name = ident!("foo");
    let mut rs = machine.create_run_state(&mut io, dummy_ctx_action(name.clone()));

    let expectations = vec![(0, 1), (1, 0), (2, 0)];
    for (arg, expected) in expectations {
        call_action(&mut rs, &mut published, name.clone(), [Value::Int(arg)])?.success();
        assert_eq!(published, [vm_struct!(F { x: expected })],);
        published.clear();
    }
    Ok(())
}

#[test]
fn test_match_optional_binding() -> anyhow::Result<()> {
    let text = r#"
        command F with StubBase {
            fields { x: int }
            policy() {}
        }
        action[null] foo(o: option[int]) {
            let y = match o {
                Some(n) => n
                None => 0
            }
            publish F { x: y }
        }
    "#;
    let machine = compile(text);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let name = ident!("foo");

    // None arm
    let mut rs = machine.create_run_state(&mut io, dummy_ctx_action(name.clone()));
    call_action(&mut rs, &mut published, name.clone(), [Value::NONE])?.success();
    assert_eq!(published, [vm_struct!(F { x: 0 })],);
    published.clear();
    drop(rs);

    // Some(n) binding arm
    let mut rs = machine.create_run_state(&mut io, dummy_ctx_action(name.clone()));
    call_action(&mut rs, &mut published, name, [Some(42)])?.success();
    assert_eq!(published, [vm_struct!(F { x: 42 })],);

    Ok(())
}

#[test]
fn test_is_some_statement() -> anyhow::Result<()> {
    let name = ident!("check_none");
    let machine = compile(POLICY_IS);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());

    // Test with a value that is not None
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, [Some(10)])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Result { x: 10 })],);

    Ok(())
}

#[test]
fn test_is_none_statement() -> anyhow::Result<()> {
    let name = ident!("check_none");
    let machine = compile(POLICY_IS);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let ctx = dummy_ctx_action(name.clone());

    // Test with a None value
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, [Value::NONE])?.success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Empty {})],);

    Ok(())
}

#[test]
fn test_negative_logical_expression() -> anyhow::Result<()> {
    let text = r#"
    action[null] foo(x: bool, y: bool) {
        if x {
            check x else test_fail()
        }
        if !y {
            check !y else test_fail()
        }
    }
    "#;
    let name = ident!("foo");
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);

    let mut rs = machine.create_run_state(&mut io, ctx);
    rs.call_action(name, [true, false])?.success();

    Ok(())
}

#[test]
fn test_pure_function() -> anyhow::Result<()> {
    let text = r#"
        command Result with StubBase {
            fields {
                x: int
            }
            policy() {}
        }

        function f(x: int) int {
            return add(x, 1) or test_fail()
        }

        action[null] foo(x: int) {
            publish Result { x: f(x) }
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);

    {
        let name = ident!("foo");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        call_action(&mut rs, &mut published, name, [3])?.success();
    }

    assert_eq!(published, [vm_struct!(Result { x: 4 })],);

    Ok(())
}

#[test]
fn test_finish_function() -> anyhow::Result<()> {
    let text = r#"
        effect Result {
            x: int
        }

        finish function f(x: int) {
            emit Result { x }
        }

        command Foo with StubBase {
            fields {
                x: int,
            }


            policy(this) {
                finish {
                    f(this.x)
                }
            }
        }
    "#;

    let mut io = TestIO::new();
    let mut machine = compile(text);

    {
        let name = ident!("Foo");
        let ctx = dummy_ctx_policy(name.clone());
        let self_struct = Struct::new(name, [KVPair::new(ident!("x"), Value::Int(3))]);
        machine
            .call_command_policy(self_struct, null_envelope(), &mut io, ctx)?
            .success();
    }

    assert_eq!(
        io.effect_stack[0],
        (
            ident!("Result"),
            vec![KVPair::new(ident!("x"), Value::Int(3)),]
        )
    );

    Ok(())
}

#[test]
fn test_check_errors() -> anyhow::Result<()> {
    let cases = [
        r#"command Foo with StubBase {
                fields {}
                policy() {
                    check false else recall default()
                }
                recall default() {
                }
            }"#,
        r#"command Foo with StubBase {
                fields {}
                policy() {
                    check false else recall bar()
                }
                recall bar() {
                }
            }"#,
    ];

    for input in cases {
        let mut io = TestIO::new();
        let machine = compile(input);
        let name = ident!("Foo");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct {
            name,
            fields: BTreeMap::new(),
        };
        let result = rs.call_command_policy(self_struct, null_envelope())?;

        assert_eq!(result, ExitReason::Check);
    }
    Ok(())
}

#[test]
fn test_coalesce_or() -> anyhow::Result<()> {
    let text = r#"
        fact Foo[i: int]=>{x: int}

        command Setup with StubBase {
            fields {}
            policy() {
                finish {
                    create Foo[i: 1]=>{x: 42}
                }
            }
        }

        action[null] test_some_or() {
            let f = query Foo[i: 1] or Foo { i: 0, x: 0 }
            check f.x == 42 else test_fail()
        }

        action[null] test_none_or() {
            let f = query Foo[i: 999] or Foo { i: 0, x: 99 }
            check f.x == 99 else test_fail()
        }

        action[null] test_chain() {
            let f = query Foo[i: 999] or query Foo[i: 888] or Foo { i: 0, x: 77 }
            check f.x == 77 else test_fail()
        }

        action[null] test_chain_first_some() {
            let f = query Foo[i: 1] or query Foo[i: 999] or Foo { i: 0, x: 0 }
            check f.x == 42 else test_fail()
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    // Setup: create the fact
    {
        let cmd_name = ident!("Setup");
        let this_data = Struct {
            name: cmd_name.clone(),
            fields: [].into(),
        };
        let ctx = dummy_ctx_policy(cmd_name);
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
    }

    // Test: Some(v) or default → v
    {
        let action_name = ident!("test_some_or");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    // Test: None or default → default
    {
        let action_name = ident!("test_none_or");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    // Test: None or None or default → default (chain)
    {
        let action_name = ident!("test_chain");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    // Test: Some(v) or None or default → v (first match wins)
    {
        let action_name = ident!("test_chain_first_some");
        let ctx = dummy_ctx_action(action_name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())?
            .success();
    }

    Ok(())
}

#[test]
fn test_nested_optionals() -> anyhow::Result<()> {
    // One check per action so a failure points at the specific case.
    let checks = [
        "Some(None) != None",
        "Some(None) == Some(None)",
        "Some(None) is Some",
        "Some(Some(5)) is Some",
        "Some(Some(5)) == Some(Some(5))",
        "Some(Some(5)) != Some(Some(1))",
    ];

    let actions = checks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            format!("action[null] c{i}() {{ check {c} else test_fail(\"check failed\") }}")
        })
        .join("\n");
    let machine = compile(&actions);

    for (i, c) in checks.iter().enumerate() {
        let mut io = TestIO::new();
        let name: Identifier = format!("c{i}").try_into().expect("valid ident");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let exit = rs
            .call_action(name, iter::empty::<Value>())
            .unwrap_or_else(|e| panic!("check {i} `{c}` errored: {e}"));
        assert_eq!(exit, ExitReason::Normal, "check {i} `{c}` failed: {exit:?}");
    }
    Ok(())
}

#[test]
fn test_envelope_in_policy_and_recall() -> anyhow::Result<()> {
    use aranya_policy_module::{arg, flavor};

    let text = r#"
        effect Recalled {}

        base[custom] Base {
            get_key(_dev: id) option[bytes] { return None }
        }

        command Foo with Base {
            fields {
                test: bytes
            }

            policy(this, envelope) {
                check envelope.payload == this.test else test_fail("invalid envelope")
                recall default(this, envelope)
            }

            recall default(this, envelope) {
                check envelope.payload == this.test else test_fail("invalid envelope")
                finish {
                    emit Recalled {}
                }
            }
        }
    "#;

    let flavors = flavor::Flavors {
        flavors: &[(
            ident!("custom"),
            flavor::Flavor {
                envelope: flavor::Struct {
                    name: ident!("CustomEnvelope"),
                    fields: &[arg!("payload", Bytes)],
                },
            },
        )],
    };

    let policy = parse(text);
    let module = Compiler::new(&policy)
        .flavors(&flavors)
        .allow_test_fail(true)
        .compile()
        .unwrap();
    let machine = Machine::from_module(module).unwrap();

    let test_data = b"thing".to_vec();

    let name = ident!("Foo");
    let ctx = dummy_ctx_policy(name);
    let mut io = TestIO::new();
    let mut rs = machine.create_run_state(&mut io, ctx);
    let result = rs.call_command_policy(
        Struct::new(
            ident!("Foo"),
            [KVPair::new(ident!("test"), test_data.clone().into())],
        ),
        Struct::new(
            ident!("CustomEnvelope"),
            [KVPair::new(ident!("payload"), test_data.into())],
        ),
    )?;
    assert_eq!(result, ExitReason::Check);
    // Recall body ran with `envelope` and `this` in scope, reached `finish`.
    assert_eq!(io.effect_stack[0].0, ident!("Recalled"));

    Ok(())
}

#[test]
fn test_debug_assert() -> anyhow::Result<()> {
    let text = r#"
    command Pub with StubBase {
        fields {}
        policy() {
            finish {}
        }
    }

    function get_false() bool {
        return false
    }

    action[null] test_debug_assert_failure() {
        // Add dummy `publish` to keep the compiler happy in release mode.
        if false { publish Pub {} }

        debug_assert(false)
    }

    action[null] test_debug_assert_failure_expression() {
        if false { publish Pub {} }
        debug_assert(get_false())
    }

    function get_true() bool {
        return true
    }

    action[null] test_debug_assert_pass() {
        if false { publish Pub {} }
        debug_assert(true)
        debug_assert(get_true())
    }
    "#;

    let policy = parse(text);

    let module = Compiler::new(&policy).debug_assertions(true).compile()?;
    let machine = Machine::from_module(module)?;

    fn run_action(machine: &Machine, action_name: Identifier) -> Result<ExitReason, MachineError> {
        let ctx = dummy_ctx_action(action_name.clone());
        let mut io = TestIO::new();
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_action(action_name, iter::empty::<Value>())
    }

    assert_eq!(
        run_action(&machine, ident!("test_debug_assert_failure"))?,
        ExitReason::Panic
    );

    assert_eq!(
        run_action(&machine, ident!("test_debug_assert_failure_expression"))?,
        ExitReason::Panic
    );

    assert_eq!(
        run_action(&machine, ident!("test_debug_assert_pass"))?,
        ExitReason::Normal
    );

    let module_no_debug = Compiler::new(&policy).debug_assertions(false).compile()?;
    let machine_no_debug = Machine::from_module(module_no_debug)?;

    let test_names = vec![
        ident!("test_debug_assert_failure"),
        ident!("test_debug_assert_failure_expression"),
        ident!("test_debug_assert_pass"),
    ];

    for test_name in test_names {
        assert_eq!(
            run_action(&machine_no_debug, test_name)?,
            ExitReason::Normal
        );
    }

    Ok(())
}

#[test]
fn test_global_let_statements() -> anyhow::Result<()> {
    let text = r#"
        let x = 42
        let y = "hello world"
        let z = true

        struct Far {
            a: int,
        }

        struct Bar {
            a: struct Far,
            b: string,
            c: bool,
        }

        let d = Bar {
            a: Far {
                a: 3
            },
            b: "y",
            c: false,
        }

        command Result with StubBase {
            fields {
                a: int,
                b: string,
                c: bool,
                d: struct Bar,
            }
            policy() {}
        }

        action[null] foo() {
            let a = add(x, 1) or test_fail()
            let b = y
            let c = !z
            publish Result { a, b, c, d }
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);

    // Check if the global variables are defined correctly in the machine
    assert_eq!(machine.globals, {
        BTreeMap::from([
            (
                ident!("d"),
                ConstValue::Struct(ConstStruct {
                    name: ident!("Bar"),
                    fields: BTreeMap::from([
                        (
                            ident!("a"),
                            ConstValue::Struct(ConstStruct {
                                name: ident!("Far"),
                                fields: BTreeMap::from([(ident!("a"), ConstValue::Int(3))]),
                            }),
                        ),
                        (ident!("b"), ConstValue::String(text!("y"))),
                        (ident!("c"), ConstValue::Bool(false)),
                    ]),
                }),
            ),
            (ident!("x"), ConstValue::Int(42)),
            (ident!("y"), ConstValue::String(text!("hello world"))),
            (ident!("z"), ConstValue::Bool(true)),
        ])
    });

    let name = ident!("foo");
    let ctx = dummy_ctx_action(name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(&mut rs, &mut published, name, iter::empty::<Value>())?.success();
    drop(rs);

    // Check if the published: struct is correct
    assert_eq!(
        published,
        [vm_struct!(Result {
            a: 43,
            b: text!("hello world"),
            c: false,
            d: vm_struct!(Bar {
                a: vm_struct!(Far { a: 3 }),
                b: text!("y"),
                c: false,
            }),
        })]
    );

    Ok(())
}

#[test]
fn test_enum_reference() -> anyhow::Result<()> {
    let text = r#"
        command Sip with StubBase {
            fields {
                a: string
            }
            policy() {}
        }

        enum Drink {
            Water, Coffee
        }

        action[null] test(type: enum Drink) {
            match type {
                Drink::Water => {
                    publish Sip { a: "bleh" }
                }
                Drink::Coffee => {
                    publish Sip { a: "mmm" }
                }
            }
        }


    "#;

    let machine = compile(text);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let name = ident!("test");
    let ctx = dummy_ctx_action(name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(
        &mut rs,
        &mut published,
        name,
        [machine
            .parse_enum("Drink::Coffee")
            .expect("enum ref is valid")],
    )?
    .success();

    drop(rs);

    assert_eq!(published, [vm_struct!(Sip { a: text!("mmm") })],);

    Ok(())
}

fn call_action<M, Args>(
    rs: &mut RunState<M>,
    published: &mut Vec<Struct>,
    name: Identifier,
    args: Args,
) -> Result<ExitReason, MachineError>
where
    M: MachineIO<MachineStack>,
    Args: IntoIterator,
    Args::Item: Into<Value>,
{
    let mut er = rs.call_action(name, args)?;
    while let ExitReason::Yield = er {
        // usually, we would seal the command and add it to the IO
        let command_struct: Struct = rs.stack.pop()?;
        published.push(command_struct);
        er = rs.run()?;
    }
    Ok(er)
}

#[test]
fn test_enum_parse() -> anyhow::Result<()> {
    let machine = compile("enum Drink { Water, Coffee }");

    assert_eq!(
        machine.parse_enum("Drink").unwrap_err().err_type,
        MachineErrorType::invalid_type("<Enum>::<Variant>", "Drink", "invalid enum reference")
    );
    assert_eq!(
        machine.parse_enum("Drink::").unwrap_err().err_type,
        MachineErrorType::NotDefined("Bad enum variant: identifier must not be empty".to_owned())
    );
    assert_eq!(
        machine.parse_enum("Coffee").unwrap_err().err_type,
        MachineErrorType::invalid_type("<Enum>::<Variant>", "Coffee", "invalid enum reference")
    );
    assert_eq!(
        machine.parse_enum("Drink::Water")?,
        Value::Enum(ident!("Drink"), 0)
    );
    assert_eq!(
        machine.parse_enum("Drink::Coffee")?,
        Value::Enum(ident!("Drink"), 1)
    );
    assert_eq!(
        machine.parse_enum("Drink::Tea").unwrap_err().err_type,
        MachineErrorType::NotDefined("no value `Tea` in enum `Drink`".to_owned())
    );

    Ok(())
}

// Module support

/// Tests serializing then deserializing a [`Module`].
#[test]
fn test_module_round_trip() {
    let policy = parse(
        r#"
fact Foo[]=>{x: int}

effect Update {
value: int
}

command Set with StubBase {
fields {
    a: int,
}
policy(this) {
    let x = this.a
    finish {
        create Foo[]=>{x}
        emit Update{value: x}
    }
}
}

command Clear with StubBase {
fields {}
policy() {
    finish {
        delete Foo[]
    }
}
}

command Increment with StubBase {
fields {}
policy() {
    let r = query Foo[]=>{x: ?} or test_fail()
    let new_x = add(r.x, 1) or test_fail()
    finish {
        update Foo[]=>{x: r.x} to {x: new_x}
        emit Update{value: new_x}
    }
}
}
"#,
    );

    let want = Compiler::new(&policy)
        .allow_test_fail(true)
        .compile()
        .unwrap();
    let machine = Machine::from_module(want.clone());

    let data = {
        let mut buf = Vec::new();
        cbor::into_writer(&want, &mut buf).unwrap();
        buf
    };
    let got: Module = cbor::from_reader(&data[..]).unwrap();
    assert_eq!(got, want);
    assert_eq!(Machine::from_module(got), machine);
}

#[test]
fn test_map() -> anyhow::Result<()> {
    let text = r#"
        fact F[i: int]=>{n: int}
        effect Result {
            value: int
        }

        command Setup with StubBase {
            policy() {
                finish {
                    create F[i:1]=>{n:1}
                    create F[i:2]=>{n:2}
                    create F[i:3]=>{n:3}
                }
            }
        }

        command Process with StubBase {
            fields {
                value: int
            }
            policy(this) {
                finish {
                    emit Result {
                        value: this.value
                    }
                }
            }
        }

        action[null] test() {
            map F[i:?] as f {
                publish Process { value: f.n }
            }
        }
    "#;

    let machine = compile(text);
    let mut io = TestIO::new();
    let mut published = Vec::new();

    // Empty results. Run test without creating facts.
    {
        let name = ident!("test");
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let prev_stack_depth = rs.stack.len();
        call_action(&mut rs, &mut published, name, iter::empty::<Value>())?.success();

        // Make sure we didn't leave any trailing values on the stack
        let stack = rs.stack.into_vec();
        assert_eq!(stack.len(), prev_stack_depth);
        assert!(published.is_empty());
    }

    // Test with some data
    {
        let name = ident!("Setup");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let self_struct = Struct::new(name, &[]);
        rs.call_command_policy(self_struct, null_envelope())?
            .success();
    }
    {
        // Create a new scope so that the Runstate is fully dropped
        // before io.borrow().publish_stack is accessed
        {
            let name = ident!("test");
            let ctx = dummy_ctx_action(name.clone());
            let mut rs = machine.create_run_state(&mut io, ctx);
            let prev_stack_depth = rs.stack.len();
            call_action(&mut rs, &mut published, name, iter::empty::<Value>())?.success();

            // Make sure we didn't leave any trailing values on the stack
            let stack = rs.stack.into_vec();
            assert_eq!(stack.len(), prev_stack_depth);
        }

        // Assert we iterated as many times as expected, and with the correct results each time.
        let expected = [1, 2, 3].map(|value| vm_struct!(Process { value: value }));
        assert_eq!(published, expected);
    }
    Ok(())
}

#[test]
fn test_map_value_constraints() -> anyhow::Result<()> {
    let text = r#"
        fact F[i: int]=>{n: int, b: bool}

        command Setup with StubBase {
            policy() {
                finish {
                    create F[i:1]=>{n:1, b:true}
                    create F[i:2]=>{n:2, b:true}
                    create F[i:3]=>{n:2, b:false}
                    create F[i:4]=>{n:3, b:true}
                    create F[i:5]=>{n:2, b:true}
                }
            }
        }

        command Process with StubBase {
            fields {
                value: int
            }
            policy() {
                finish {}
            }
        }

        action[null] one_value(n: int) {
            map F[i:?]=>{n:n, b:?} as f {
                publish Process { value: f.i }
            }
        }

        action[null] all_values(n: int) {
            map F[i:?]=>{n:n, b:true} as f {
                publish Process { value: f.i }
            }
        }

        action[null] nested(n: int) {
            map F[i:?]=>{n:1, b:?} as f {
                publish Process { value: f.i }
                map F[i:?]=>{n:n, b:true} as g {
                    publish Process { value: g.i }
                }
            }
        }
    "#;

    let machine = compile(text);
    let mut io = TestIO::new();
    {
        let name = ident!("Setup");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        rs.call_command_policy(Struct::new(name, &[]), null_envelope())?
            .success();
    }

    let mut run = |name: Identifier, n: i64| -> anyhow::Result<Vec<Struct>> {
        let mut published = Vec::new();
        let ctx = dummy_ctx_action(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        call_action(&mut rs, &mut published, name, [Value::Int(n)])?.success();
        Ok(published)
    };
    let process = |ids: &[i64]| -> Vec<Struct> {
        ids.iter()
            .map(|&value| vm_struct!(Process { value: value }))
            .collect()
    };

    // Only facts whose values match are visited.
    assert_eq!(run(ident!("one_value"), 2)?, process(&[2, 3, 5]));
    assert_eq!(run(ident!("all_values"), 2)?, process(&[2, 5]));
    assert_eq!(run(ident!("nested"), 2)?, process(&[1, 2, 5]));
    // The body never runs when nothing matches.
    assert_eq!(run(ident!("one_value"), 9)?, process(&[]));
    Ok(())
}

#[test]
fn test_optional_type_validation() -> anyhow::Result<()> {
    let text = r#"
        command TypeValidation with StubBase {
            fields {
                maybe_int: option[int],
                name: string,
            }
            policy() {
                finish {}
            }
        }

        action[null] type_validation(maybe_int_input: option[int], name_input: string) {
            publish TypeValidation{maybe_int: maybe_int_input, name: name_input}
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(text);

    let cases = [
        (
            Ok(ExitReason::Normal),
            [
                KVPair::new(ident!("maybe_int"), Value::NONE),
                KVPair::new(ident!("name"), Value::String(text!("foo"))),
            ],
        ),
        (
            Ok(ExitReason::Normal),
            [
                KVPair::new(ident!("maybe_int"), Value::from(Some(5))),
                KVPair::new(ident!("name"), Value::String(text!("foo"))),
            ],
        ),
        (
            Err(MachineErrorType::invalid_type(
                "string",
                "option[_]",
                "invalid function argument",
            )),
            [
                KVPair::new(ident!("maybe_int"), Value::NONE),
                KVPair::new(ident!("name"), Value::NONE),
            ],
        ),
    ];

    for case in cases {
        let (expected, args) = case;

        // action call validation
        {
            let name = ident!("type_validation");
            let ctx = dummy_ctx_action(name.clone());
            let mut rs = machine.create_run_state(&mut io, ctx);
            let action_args = args.iter().map(KVPair::value).cloned();

            assert_eq!(
                call_action(&mut rs, &mut published, name, action_args).map_err(|e| e.err_type),
                expected
            );
        }

        // command call validation
        {
            let name = ident!("TypeValidation");
            let ctx = dummy_ctx_policy(name.clone());
            let mut rs = machine.create_run_state(&mut io, ctx);

            assert_eq!(
                rs.call_command_policy(Struct::new(name, args), null_envelope())
                    .map_err(|e| e.err_type),
                expected
            );
        }
    }

    Ok(())
}

#[test]
fn test_block_expression() -> anyhow::Result<()> {
    let policy_text = r#"
        command TestCommand with StubBase {
            fields {
                x: int
            }


            policy() {
            }
        }

        action[null] test() {
            let a = 3
            let b = 4
            let x = {
                let c = 5
                : saturating_add(saturating_add(a, b), c)
            }

            publish TestCommand {
                x
            }
        }
    "#;

    let mut io = TestIO::new();
    let mut published = Vec::new();
    let machine = compile(policy_text);
    let name = ident!("test");
    let args: [Value; 0] = [];
    let ctx = dummy_ctx_action(name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    let r = call_action(&mut rs, &mut published, name, args)?;
    assert_eq!(r, ExitReason::Normal);

    assert_eq!(published, [vm_struct!(TestCommand { x: 12 })]);

    Ok(())
}

#[test]
fn test_substruct_happy_path() -> anyhow::Result<()> {
    let policy_str = r#"
        command Foo with StubBase {
            fields {
                x: int,
                y: bool,
            }
            policy() {}
        }
        struct Bar {
            x: int,
            y: bool,
            z: string,
        }
        action[null] baz(source: struct Bar) {
            publish source substruct Foo
        }
    "#;
    let machine = compile(policy_str);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let action_name = ident!("baz");
    let ctx = dummy_ctx_action(action_name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(
        &mut rs,
        &mut published,
        action_name,
        [Value::Struct(Struct::new(
            ident!("Bar"),
            [
                (ident!("x"), Value::Int(30)),
                (ident!("y"), Value::Bool(false)),
                (ident!("z"), Value::String(text!("lorem"))),
            ],
        ))],
    )?
    .success();
    drop(rs);

    assert_eq!(published, [vm_struct!(Foo { x: 30, y: false })]);
    Ok(())
}

#[test]
fn test_struct_composition() -> anyhow::Result<()> {
    let policy_str = r#"
        command Foo with StubBase {
            fields {
                x: int,
                y: bool,
                z: string,
            }
            policy() {}
        }
        struct Bar {
            x: int,
            y: bool,
            z: string,
        }
        action[null] baz(source: struct Bar, x: int) {
            publish Foo { x, ...source }
        }
    "#;
    let machine = compile(policy_str);
    let mut io = TestIO::new();
    let mut published = Vec::new();
    let action_name = ident!("baz");
    let ctx = dummy_ctx_action(action_name.clone());
    let mut rs = machine.create_run_state(&mut io, ctx);
    call_action(
        &mut rs,
        &mut published,
        action_name,
        [
            Value::Struct(Struct::new(
                ident!("Bar"),
                [
                    (ident!("x"), Value::Int(30)),
                    (ident!("y"), Value::Bool(false)),
                    (ident!("z"), Value::String(text!("lorem"))),
                ],
            )),
            Value::Int(10),
        ],
    )?
    .success();
    drop(rs);

    let lorem = Value::String(text!("lorem"));

    assert_eq!(
        published,
        [vm_struct!(Foo {
            x: 10,
            y: false,
            z: lorem,
        })]
    );
    Ok(())
}

#[test]
fn test_boolean_operators() {
    fn check(expr: &str) {
        let machine = compile(&format!(
            "action[null] f() {{ check {expr} else test_fail() }}"
        ));
        let mut io = TestIO::new();
        let ctx = dummy_ctx_action(ident!("f"));
        let mut rs = machine.create_run_state(&mut io, ctx);
        let exit = rs
            .call_action(ident!("f"), iter::empty::<Value>())
            .expect("action runs");
        assert_eq!(exit, ExitReason::Normal);
        assert!(rs.stack.is_empty());
    }

    check("true && true");
    check("!(true && false)");
    check("!(false && true)");
    check("!(false && false)");

    check("!(false || false)");
    check("true || false");
    check("false || true");
    check("true || true");
}

#[test]
fn test_boolean_short_circuit() {
    /// Evaluates `return bool2int(expr)`, using an action since functions aren't exported.
    fn run(expr: &str) -> i64 {
        let machine = compile(&format!(
            r#"
            action[null] f() result[unit, int] {{ return Err(g()) }}
            function g() int {{ return if {expr} {{ : 1 }} else {{ : 0 }} }}
            "#
        ));
        let mut io = TestIO::new();
        let ctx = dummy_ctx_action(ident!("f"));
        let mut rs = machine.create_run_state(&mut io, ctx);

        rs.call_action(ident!("f"), iter::empty::<Value>())
            .expect("action runs")
            .success();

        rs.stack
            .pop::<Result<(), i64>>()
            .expect("stack has value")
            .expect_err("value is err")
    }

    assert_eq!(run("true && return 2"), 2); // eval rhs
    assert_eq!(run("false && return 2"), 0); // && short-circuits to false
    assert_eq!(run("true || return 2"), 1); // || short-circuits to true
    assert_eq!(run("false || return 2"), 2); // eval rhs
}

#[test]
fn test_test_fail() {
    fn run(cond: &str) -> ExitReason {
        let machine = compile(&format!(
            "action[null] f() {{ check {cond} else test_fail() }}"
        ));
        let mut io = TestIO::new();
        let ctx = dummy_ctx_action(ident!("f"));
        let mut rs = machine.create_run_state(&mut io, ctx);

        rs.call_action(ident!("f"), iter::empty::<Value>())
            .expect("action runs")
    }

    // Passing check should continue
    assert_eq!(run("true"), ExitReason::Normal);
    // Failing check should panic
    assert_eq!(run("false"), ExitReason::Panic);
}

#[test]
fn test_comparison_operators() {
    fn check(expr: &str) {
        let machine = compile(&format!(
            "action[null] f() {{ check {expr} else test_fail() }}"
        ));
        let mut io = TestIO::new();
        let ctx = dummy_ctx_action(ident!("f"));
        let mut rs = machine.create_run_state(&mut io, ctx);
        let exit = rs
            .call_action(ident!("f"), iter::empty::<Value>())
            .expect("action runs");
        assert_eq!(exit, ExitReason::Normal);
        assert!(rs.stack.is_empty());
    }

    check("1 < 2");
    check("1 <= 2");
    check("!(1 > 2)");
    check("!(1 >= 2)");

    check("2 > 1");
    check("2 >= 1");
    check("!(2 < 1)");
    check("!(2 <= 1)");
}

#[test]
fn test_struct_conversion() -> anyhow::Result<()> {
    let policy = r#"
        struct Foo { y: string, x: int }

        command Bar with StubBase {
            fields { x: int, y: string }
            policy() {}
        }

        function new_foo(x: int, y: string) struct Foo {
            return Foo { y, x }
        }

        action[null] test() {
            let foo = Foo { y: "abc", x: 42 }
            publish foo as Bar // var reference
            publish Foo { y: "b", x: 1 } as Bar // struct literal
            publish new_foo(5, "def") as Bar // function return value
            publish Bar { x: 100, y: "xyz" } as Bar
        }
        "#;

    let machine = compile(policy);
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(ident!("test"));
    let mut rs = machine.create_run_state(&mut io, ctx);
    let mut published = Vec::new();
    let _ = call_action(
        &mut rs,
        &mut published,
        ident!("test"),
        iter::empty::<Value>(),
    )?;
    assert_eq!(
        published[0],
        vm_struct!(Bar {
            x: Value::Int(42),
            y: Value::String(text!("abc")),
        })
    );
    assert_eq!(
        published[1],
        vm_struct!(Bar {
            x: Value::Int(1),
            y: Value::String(text!("b")),
        })
    );
    assert_eq!(
        published[2],
        vm_struct!(Bar {
            x: Value::Int(5),
            y: Value::String(text!("def")),
        })
    );
    assert_eq!(
        published[3],
        vm_struct!(Bar {
            x: Value::Int(100),
            y: Value::String(text!("xyz")),
        })
    );
    Ok(())
}

#[test]
fn test_source_lookup() -> anyhow::Result<()> {
    let text = r#"
        action[null] foo() {
            check true else test_fail()
            // before
            check false else test_fail()
            // after
            check true else test_fail()
        }
    "#;

    let name = ident!("foo");
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);
    let mut rs = machine.create_run_state(&mut io, ctx);

    let result = rs.call_action(name, iter::empty::<Value>())?;
    assert_eq!(result, ExitReason::Panic);
    assert!(rs.stack.is_empty());

    let source = rs.source_location().expect("could not get source location");
    assert_eq!(
        source,
        concat!("at row 4 col 13:\n", "\tcheck false else test_fail()",)
    );

    Ok(())
}

#[test]
fn test_return_expression() -> anyhow::Result<()> {
    let text = r#"
        action[null] foo() {
            check 42 == bar() else test_fail()
        }

        function bar() int {
            let _x = baz(
                12,
                return 42,
                13,
            )
            return test_fail("unreachable")
        }

        function baz(_x: int, _y: int, _z: int) int {
            return test_fail("unreachable")
        }
    "#;

    let name = ident!("foo");
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);
    let mut rs = machine.create_run_state(&mut io, ctx);

    rs.call_action(name, iter::empty::<Value>())?.success();
    assert!(rs.stack.is_empty());

    Ok(())
}

#[test]
fn test_return_statement_in_expr() -> anyhow::Result<()> {
    let text = r#"
        action[null] foo() {
            check 42 == bar() else test_fail()
        }

        function bar() int {
            let _x = baz(
                12,
                { return 42 : test_fail("unreachable") },
                13,
            )
            return test_fail("unreachable")
        }

        function baz(_x: int, _y: int, _z: int) int {
            return test_fail("unreachable")
        }
    "#;

    let name = ident!("foo");
    let mut io = TestIO::new();
    let ctx = dummy_ctx_action(name.clone());
    let machine = compile(text);
    let mut rs = machine.create_run_state(&mut io, ctx);

    rs.call_action(name, iter::empty::<Value>())?.success();
    assert!(rs.stack.is_empty());

    Ok(())
}

#[test]
fn test_result() -> anyhow::Result<()> {
    let text = r#"
        enum Error {
            Fail
        }

        effect Result {
            r: result[int, enum Error]
        }

        command DoWork with StubBase {
            fields {
                succeed: bool
            }
            policy(this) {
                let e = match try(this.succeed) {
                    Ok(v) => Result { r: Ok(v) }
                    Err(e) => Result { r: Err(e) }
                }
                finish {
                    emit e
                }
            }
        }

        function try(succeed: bool) result[int, enum Error] {
            return Ok(try_return(succeed)?)
        }

        function try_return(succeed: bool) result[int, enum Error] {
            let r = match succeed {
                true => Ok(42)
                false => return Err(Error::Fail) // early return from match
            }
            return r
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    // Test with succeed=true, should emit Ok(42)
    {
        let name = ident!("DoWork");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("succeed"), Value::Bool(true))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[0],
            (
                ident!("Result"),
                vec![KVPair::new(
                    ident!("r"),
                    Value::Result(Ok(Box::new(Value::Int(42))))
                ),]
            )
        );
    }

    // Test with succeed=false, should emit Err(Err::Fail)
    {
        let name = ident!("DoWork");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("succeed"), Value::Bool(false))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[1],
            (
                ident!("Result"),
                vec![KVPair::new(
                    ident!("r"),
                    Value::Result(Err(Box::new(Value::Enum(ident!("Error"), 0))))
                ),]
            )
        );
    }

    Ok(())
}

#[test]
fn test_match_patterns() -> anyhow::Result<()> {
    let text: &str = r#"
        effect Result {
            n: int
        }

        command DoMatch with StubBase {
            fields {
                n: int
            }
            policy(this) {
                let r = Ok(this.n)
                let out = match r {
                    Ok(5) => Result { n: 5 }
                    Ok(6) => Result { n: 6 }
                    Err(never) => never
                    _ => Result { n: 0 }
                }
                finish {
                    emit out
                }
            }
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    // n=5 should take the Ok(5) branch.
    {
        let name = ident!("DoMatch");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("n"), Value::Int(5))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[0],
            (
                ident!("Result"),
                vec![KVPair::new(ident!("n"), Value::Int(5))]
            )
        );
    }

    // n=6 should take the Ok(6) branch.
    {
        let name = ident!("DoMatch");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("n"), Value::Int(6))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[1],
            (
                ident!("Result"),
                vec![KVPair::new(ident!("n"), Value::Int(6))]
            )
        );
    }

    Ok(())
}

#[test]
fn test_unit() -> anyhow::Result<()> {
    let text = r#"
        enum Error {
            Fail,
        }

        effect Yes {
            n: int,
        }

        effect No {
            err: enum Error,
        }

        function verify(n: int) result[unit, enum Error] {
            return if n == 42 {
                : Ok(Unit)
            } else {
                : Err(Error::Fail)
            }
        }

        command DoMatch with StubBase {
            fields {
                n: int
            }
            policy(this) {
                match verify(this.n) {
                    Ok(Unit) => {
                        finish {
                            emit Yes {
                                n: this.n,
                            }
                        }
                    }
                    Err(e) => {
                        finish {
                            emit No {
                                err: e,
                            }
                        }
                    }
                }
            }
        }
    "#;

    let mut io = TestIO::new();
    let machine = compile(text);

    // n=42 should emit Yes
    {
        let name = ident!("DoMatch");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("n"), Value::Int(42))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[0],
            (
                ident!("Yes"),
                vec![KVPair::new(ident!("n"), Value::Int(42))]
            )
        );
    }

    // n=99 should emit No
    {
        let name = ident!("DoMatch");
        let ctx = dummy_ctx_policy(name.clone());
        let mut rs = machine.create_run_state(&mut io, ctx);
        let this_data = Struct::new(name, [KVPair::new(ident!("n"), Value::Int(99))]);
        rs.call_command_policy(this_data, null_envelope())?
            .success();
        assert_eq!(
            io.effect_stack[1],
            (
                ident!("No"),
                vec![KVPair::new(ident!("err"), Value::Enum(ident!("Error"), 0))]
            )
        );
    }

    Ok(())
}

#[test]
fn test_recall_with_args() -> anyhow::Result<()> {
    let text = r#"
        effect MyError {
            x: int,
            y: string
        }

        command Foo with StubBase {
            fields {
                x: int,
                y: string
            }
            policy() {
                check false else recall test(1, "oops")
            }
            recall test(a: int, b: string) {
                finish {
                    emit MyError { x: a, y: b }
                }
            }
        }
    "#;

    let machine = compile(text);
    let mut io = TestIO::new();

    let name = ident!("Foo");
    let this_data = Struct::new(
        name.clone(),
        [
            KVPair::new(ident!("x"), Value::from(42)),
            KVPair::new(ident!("y"), Value::from(text!("hello"))),
        ],
    );
    let envelope = null_envelope();

    // Exec command
    let ctx = dummy_ctx_policy(name);
    let mut rs = machine.create_run_state(&mut io, ctx);
    let result = rs.call_command_policy(this_data, envelope)?;
    assert_eq!(result, ExitReason::Check);

    // Effect should be emitted from the inline recall body with the supplied args.
    assert_eq!(
        io.effect_stack[0],
        (
            ident!("MyError"),
            vec![
                KVPair::new(ident!("x"), Value::Int(1)),
                KVPair::new(ident!("y"), Value::String(text!("oops"))),
            ]
        )
    );

    Ok(())
}
