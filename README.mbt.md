# MoonSignal executable examples

The examples inject a deterministic RNG so that tests are repeatable. In an
application, supply a cryptographically secure RNG and trusted peer identities.
The group examples carry distributions directly between test participants.
Applications transport those distributions over authenticated, confidential
pairwise sessions.

Applications provide trusted peer identity keys and a cryptographically secure
random source. This executable example uses a deterministic source for testing.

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
test "accept a PQXDH first message with one-time curve and KEM prekeys" {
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
  assert_eq(sender.decrypt(recipient.encrypt(b"confirmed"), rng), b"confirmed")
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
