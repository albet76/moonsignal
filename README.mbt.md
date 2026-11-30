# Establish a session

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
```
