# MoonSignal

MoonSignal is a pure MoonBit library for asynchronous encrypted sessions and
group messaging. You provide trusted peer identities, a cryptographically
secure random source, transport and durable storage. The examples use
predictable test bytes. Never use `ExampleRng` for real keys.

## Try it in another module

From the root of an existing MoonBit module, run the following command.

```sh
moon add albet76/moonsignal@0.2.0
```

The examples are tested with `moonc 1.0.0-rc3`. To work from a checkout,
see the [repository guide](https://github.com/albet76/moonsignal#run-the-examples)
for runnable chat and group examples with their expected output.

In an empty consumer package, put these imports in `moon.pkg`.

```moon.pkg
import {
  "albet76/moonsignal",
  "albet76/moonsignal/crypto",
  "albet76/moonsignal/group",
  "albet76/moonsignal/pqxdh",
  "albet76/moonsignal/ratchet",
  "albet76/moonsignal/wire",
} for "test"
```

Copy the MoonBit block below into `chat_test.mbt` and run `moon test --target wasm`.
The examples cover four integration paths. CI runs them again from the release
ZIP using this import list in an independent module.

| Goal | Start here | Responsibility of the application |
| --- | --- | --- |
| Send to an offline peer | `Session::start` and `Session::accept` | Authenticate the peer and keep replay records when reusing prekeys. |
| Add ML-KEM-1024 | `Session::start_pq` and `Session::accept_pq` | Save prekey consumption and the accepted session together. Protect snapshots against disclosure and rollback. |
| Hide ratchet headers | `HeaderRatchet` | Agree on the mode before starting the ratchet. Compare Safety Numbers over a trusted channel. |
| Rotate a group sender key | `Sender::rotate` and `Receiver::install` | Deliver each distribution over confidential, authenticated pairwise sessions to current members only. |

MoonSignal uses its own framing and KDF labels. Peers must use the same
profile. XEdDSA signing uses variable-time BigInt arithmetic and needs
hardening and independent review before production use.
See the [protocol references and compatibility limits](https://github.com/albet76/moonsignal#scope-and-verification).

## Executable examples

```mbt check
///|
struct ExampleRng {
  mut call : Int32
}

///|
impl @moonsignal.CryptoRng for ExampleRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 31 + i).to_byte()
  }
}

///|
test "exchange an authenticated message" {
  let rng : &@moonsignal.CryptoRng = ExampleRng::{ call: 0, }
  let alice_key = @moonsignal.DhKeyPair::generate(rng)
  let bob_key = @moonsignal.DhKeyPair::generate(rng)
  let signed = @moonsignal.DhKeyPair::generate(rng)
  let keys = @moonsignal.ResponderKeys::new(bob_key, 1, signed, rng)
  let (alice, first) = @moonsignal.Session::start(
    alice_key,
    bob_key.public,
    keys.bundle(None),
    b"hello Bob",
    rng,
  )
  let (bob, plaintext) = @moonsignal.Session::accept(
    keys,
    alice_key.public,
    @moonsignal.InitialMessage::decode(first.encode()),
    rng,
  )
  assert_eq(plaintext, b"hello Bob")
  assert_eq(alice.decrypt(bob.encrypt(b"hello Alice"), rng), b"hello Alice")
}

///|
test "restore a PQXDH session with an outstanding delayed message" {
  let rng : &@moonsignal.CryptoRng = ExampleRng::{ call: 0, }
  let alice = @moonsignal.DhKeyPair::generate(rng)
  let bob = @moonsignal.DhKeyPair::generate(rng)
  let signed = @moonsignal.DhKeyPair::generate(rng)
  let curve = @moonsignal.ResponderKeys::new(bob, 10, signed, rng)
  curve.add_one_time(11, @moonsignal.DhKeyPair::generate(rng))
  let keys = @pqxdh.ResponderKeys::new(curve, 20, rng)
  keys.add_one_time(21, rng)
  let (sender, first) = @moonsignal.Session::start_pq(
    alice,
    bob.public,
    keys.bundle(Some(11), Some(21)),
    b"hybrid hello",
    rng,
  )
  let (recipient, opened) = @moonsignal.Session::accept_pq(
    keys,
    alice.public,
    @moonsignal.PqInitialMessage::decode(first.encode()),
    rng,
  )
  assert_eq(opened, b"hybrid hello")
  let delayed = sender.encrypt(b"first")
  let next = sender.encrypt(b"second")
  assert_eq(recipient.decrypt(next, rng), b"second")
  let restored = @moonsignal.Session::restore(recipient.snapshot())
  assert_eq(restored.decrypt(delayed, rng), b"first")
  assert_eq(sender.decrypt(restored.encrypt(b"confirmed"), rng), b"confirmed")
}

///|
test "authenticate an encrypted header and verify a peer identity" {
  let rng : &@moonsignal.CryptoRng = ExampleRng::{ call: 0, }
  let alice = @moonsignal.DhKeyPair::generate(rng)
  let bob = @moonsignal.DhKeyPair::generate(rng)
  let agreement = @crypto.random_bytes(rng, 32)
  let sender = @ratchet.HeaderRatchet::init_alice(agreement, bob.public, rng)
  let recipient = @ratchet.HeaderRatchet::init_bob(agreement, bob)
  let envelope = sender.encrypt(b"hidden header", b"context", rng)
  assert_eq(recipient.decrypt(envelope, b"context", rng), b"hidden header")
  let alice_number = @wire.SafetyNumber::new(
    b"alice",
    alice.public,
    b"bob",
    bob.public,
  )
  let bob_number = @wire.SafetyNumber::new(
    b"bob",
    bob.public,
    b"alice",
    alice.public,
  )
  assert_eq(alice_number.display(), bob_number.display())
  assert_true(alice_number.matches_scan(bob_number.scan_payload()))
}

///|
test "receive a group message and install an authenticated rotation" {
  let rng : &@moonsignal.CryptoRng = ExampleRng::{ call: 0, }
  let id = @crypto.random_bytes(rng, @wire.group_id_size)
  let sender = @group.Sender::new(id, rng)
  let bob = @group.Receiver::new(id, sender.distribution())
  assert_eq(bob.decrypt(sender.encrypt(b"group hello", rng)), b"group hello")
  sender.rotate(rng)
  bob.install(sender.distribution())
  assert_eq(bob.decrypt(sender.encrypt(b"new epoch", rng)), b"new epoch")
}
```
