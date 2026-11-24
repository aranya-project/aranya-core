---
policy-version: 2
---

This policy facilitates the full use of the `envelope_ffi`. To do that we need to
introduce several supporting FFIs, `crypto_ffi`, `device_ffi`, `idam_ffi`,
`perspective_ffi`. Together they give us the necessary functionality to satisfy
the seal and open blocks. The key difference between this policy and the
`basic-policy.md` is that the basic policy is setup to use the `TestFfiEnvelope`.
Both policies however contain the same sets of on-graph commands, Init, Create, Increment,
and Decrement.

This policy also supplies sample ephemeral commands, `CreateGreeting` and
`VerifyGreeting`. Ephemeral (session) commands are not added to the graph of
commands and do not persist any changes to the factDB. Hence, they are also not
delivered through syncs and should be transmitted via some other mechanism.

```policy
use idam;
use perspective;
use device;

base[init] BaseInit {
    fields {
        sign_pk: bytes,
    }
    get_key(this, _dev: id) option[bytes] {
        return Some(this.sign_pk);
    }
}

base[basic] BaseSelfSigned {
    fields {
        sign_pk: bytes,
    }
    get_key(this, _dev: id) option[bytes] {
        return Some(this.sign_pk);
    }
}

base[basic] Base {
    get_key(device_id: id) option[bytes] {
        return match query DeviceSignKey[device_id] {
            Some(f) => Some(f.key)
            None => None
        };
    }
}

base[ephemeral] Ephemeral {
    get_key(device_id: id) option[bytes] {
        return match query DeviceSignKey[device_id] {
            Some(f) => Some(f.key)
            None => None
        };
    }
}

fact Stuff[a: int]=>{x: int}

effect StuffHappened {
    a: int,
    x: int,
}

// `Message` is one of the facts we will interact with in the ephemeral sessions.
fact Message[msg: string]=>{value: string}

// `Greeting` is an effect we will emit from the `CreateGreeting` command.
effect Greeting {
    key: string,
    value: string,
}

// `Success` is a simple effect we can emit to our test to indicate that a command
// has succeeded.
effect Success {
    value: bool,
}

// A device's public SigningKey.
fact DeviceSignKey[device_id: id]=>{key_id: id, key: bytes}

// A device's public IdentityKey.
//
// NB: `key_id` is also the DeviceId.
fact DeviceIdentKey[device_id: id]=>{key: bytes}

// A device's set of public DeviceKeys
struct DeviceKeyBundle {
    device_id: id,
    ident_pk: bytes,
    sign_pk: bytes,
}

// Data needed to add a new device to the team.
struct NewDevice {
    device_id: id,
    ident_pk: bytes,
    sign_pk_id: id,
    sign_pk: bytes,
}

// Returns the role: string.
function Role_Device() string {
    return "Role::Device";
}

// Derives the key ID for each of the DeviceKeys in the bundle and
// checks that `device_id` matches the ID derived from `ident_pk`.
// (The IdentityKey's ID is the DeviceId.)
function authorized_device_key_ids(device_keys: struct DeviceKeyBundle) result[struct NewDevice, unit] {
    let got_device_id = idam::derive_device_id(device_keys.ident_pk);

    check got_device_id == device_keys.device_id else return Err(Unit);

    let sign_pk_id = idam::derive_sign_key_id(device_keys.sign_pk);

    return Ok(NewDevice {
        device_id: device_keys.device_id,
        ident_pk: device_keys.ident_pk,
        sign_pk_id,
        sign_pk: device_keys.sign_pk,
    });
}

action[init] initialize(nonce: int, sign_pk: bytes) {
    publish Init { nonce, sign_pk };
}

command Init with BaseInit {
    fields {
        nonce: int,
    }

    policy(this) {
        check this.nonce > 0 else test_fail("nonce must be positive");
        finish {}
    }
}

action[basic] add_device_keys(ident_pk: bytes, sign_pk: bytes) {
    publish AddDeviceKeys { ident_pk, sign_pk };
}

command AddDeviceKeys with BaseSelfSigned {
    attributes {
        priority: 0,
    }

    fields {
        ident_pk: bytes,
    }

    policy(this, envelope) {
        let author = envelope.author_id;
        let device_id = idam::derive_device_id(this.ident_pk);
        check author == device_id else test_fail("author must be device");

        let device_keys = DeviceKeyBundle {
            device_id: author,
            ident_pk: this.ident_pk,
            sign_pk: this.sign_pk,
        };

        let key_ids = match authorized_device_key_ids(device_keys) {
            Ok(d) => d
            Err(Unit) => recall reject()
        };

        finish {
            create DeviceSignKey[device_id: key_ids.device_id]=>{key_id: key_ids.sign_pk_id, key: key_ids.sign_pk};
            create DeviceIdentKey[device_id: key_ids.device_id]=>{key: key_ids.ident_pk};
        }
    }
    recall reject() {}
}

action[basic] create_action(v: int) {
    publish Create{
        key_a: 1,
        value: v,
    };
}

command Create with Base {
    attributes {
        priority: 0,
    }

    // Local variables for command
    fields {
        key_a: int,
        value: int,
    }

    policy(this) {
        finish {
            create Stuff[a: this.key_a]=>{x: this.value};
            emit StuffHappened{a: this.key_a, x: this.value};
        }
    }
}

action[basic] increment(v: int) {
    publish Increment{
        key_a: 1,
        value: v,
    };
}

command Increment with Base {
    attributes {
        priority: 0,
    }

    fields {
        key_a: int,
        value: int,
    }

    policy(this) {
        let stuff = query Stuff[a: this.key_a]=>{x: ?} or test_fail();
        let new_x = add(stuff.x, this.value) or test_fail();
        check new_x < 25 else test_fail("new_x out of range");

        finish {
            update Stuff[a: this.key_a]=>{x: stuff.x} to {x: new_x};
            emit StuffHappened{a: this.key_a, x: new_x};
        }
    }
}

action[basic] decrement(v: int) {
    publish Decrement{
        key_a: 1,
        value: v,
    };
}

command Decrement with Base {
    attributes {
        priority: 0,
    }

    fields {
        key_a: int,
        value: int,
    }

    policy(this) {
        let stuff = query Stuff[a: this.key_a]=>{x: ?} or test_fail();
        let new_x = sub(stuff.x, this.value) or test_fail();

        finish {
            update Stuff[a: this.key_a]=>{x: stuff.x} to {x: new_x};
            emit StuffHappened{a: this.key_a, x: new_x};
        }
    }
}

// The `create_greeting` action calls the command `CreateGreeting`.
action[ephemeral] create_greeting(key: string, value: string) {
    publish CreateGreeting { key, value };
}

// `CreateGreeting` is an ephemeral command that creates a fact that lives for
// the lifetime of the session it was called in.
command CreateGreeting with Ephemeral {
    fields {
        key: string,
        value: string,
    }

    policy(this) {
        finish {
            // Write the Message fact to the session factDB
            create Message[msg: this.key]=>{value: this.value};
            // Return our value
            emit Greeting { key: this.key, value: this.value };
        }
    }
}

// The `verify_hellos` action calls the command `VerifyGreeting` twice to verify
// the messages.
action[ephemeral] verify_hellos() {
    publish VerifyGreeting {
        key: "greeting1",
        value: "hello1",
    };
    publish VerifyGreeting {
        key: "greeting2",
        value: "hello2",
    };
}

// `VerifyGreeting` is an ephemeral command that looks up the Message fact and
// compares the contents with the value passed in. It is meant to be used in
// conjunction with `CreateGreeting`, where CreateGreeting writes to the factDB
// and VerifyGreeting checks it's contents.
command VerifyGreeting with Ephemeral {
    fields {
        key: string,
        value: string,
    }

    // A command can write to a temporary session fact that will be available
    // within the same session. We can query the session factDB and do something
    // with that data.
    policy(this) {
        let greeting = query Message[msg: this.key]=>{value: ?} or test_fail();
        // Check that the stored value in the Message fact we look up matches
        // the value passed into the command.
        check greeting.value == this.value else test_fail("greeting mismatch");
        finish {
            emit Success{value: true};
        }
    }
}

action[basic] verify_no_hello() {
    publish VerifyNoHello {};
}

// `VerifyNoHello` is a command that verifies that there are no greetings in
// the factDB persisted to the graph.
command VerifyNoHello with Base {
    attributes {
        priority: 0,
    }

    fields {}

    policy() {
        check !exists Message[msg: ?]=>{value: ?} else test_fail("message already exists");
        finish {
            emit Success{value: true};
        }
    }
}
```

```
