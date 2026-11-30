///|
/// Predictable bytes for this example only.
struct DemoRng {
  mut call : Int32
}

///|
impl @moonsignal.CryptoRng for DemoRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 37 + i).to_byte()
  }
}

///|
fn main raise {
  let rng : &@moonsignal.CryptoRng = DemoRng::{ call: 0, }
  let alice_key = @moonsignal.DhKeyPair::generate(rng)
  let bob_key = @moonsignal.DhKeyPair::generate(rng)
  let signed = @moonsignal.DhKeyPair::generate(rng)
  let bob_prekeys = @moonsignal.ResponderKeys::new(bob_key, 7, signed, rng)
  bob_prekeys.add_one_time(8, @moonsignal.DhKeyPair::generate(rng))

  let bundle = @moonsignal.PreKeyBundle::decode(
    bob_prekeys.bundle(Some(8)).encode(),
  )
  let (alice, first) = @moonsignal.Session::start(
    alice_key,
    bob_key.public,
    bundle,
    b"hello Bob",
    rng,
  )
  let (bob, hello) = @moonsignal.Session::accept(
    bob_prekeys,
    alice_key.public,
    @moonsignal.InitialMessage::decode(first.encode()),
    rng,
  )
  guard hello == b"hello Bob" else { fail("X3DH message mismatch") }
  println("X3DH 4-DH handshake complete. Bob received Alice's first message.")

  let early = alice.encrypt(b"early")
  let late = alice.encrypt(b"late")
  let delivered_late = @moonsignal.SignalMessage::decode(late.encode())
  guard bob.decrypt(delivered_late, rng) == b"late" else {
    fail("late message mismatch")
  }
  guard bob.decrypt(early, rng) == b"early" else {
    fail("early message mismatch")
  }
  println("Bob decrypted messages 2 and 1 in that order.")

  try bob.decrypt(early, rng) catch {
    @crypto.DuplicateMessage(1) => println("Bob rejected replay of message 1.")
    error => raise error
  } noraise {
    _ => fail("expected a replay failure")
  }

  let restored_bob = @moonsignal.Session::restore(bob.snapshot())
  guard alice.decrypt(restored_bob.encrypt(b"hello Alice"), rng) ==
    b"hello Alice" else {
    fail("reply from restored state mismatch")
  }
  println("Alice decrypted Bob's reply after Bob restored his session.")
}
