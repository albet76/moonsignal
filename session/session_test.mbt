///|
struct SessionRng {
  mut calls : Int32
}

///|
impl @crypto.CryptoRng for SessionRng with fn fill_bytes(self, buffer) {
  self.calls += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.calls * 29 + i).to_byte()
  }
}

///|
test "session opens and restores after out-of-order delivery" {
  let rng : &@crypto.CryptoRng = SessionRng::{ calls: 0, }
  let alice_key = @crypto.DhKeyPair::generate(rng)
  let bob_key = @crypto.DhKeyPair::generate(rng)
  let bob_keys = @x3dh.ResponderKeys::new(
    bob_key,
    7,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  bob_keys.add_one_time(8, @crypto.DhKeyPair::generate(rng))
  let (alice, first) = @session.Session::start(
    alice_key,
    bob_key.public,
    bob_keys.bundle(Some(8)),
    b"hi Bob",
    rng,
  )
  let store = @session.MemoryStore::new()
  let (bob, plaintext) = @session.Session::accept(
    bob_keys,
    alice_key.public,
    @session.InitialMessage::decode(first.encode()),
    rng,
  )
  assert_eq(plaintext, b"hi Bob")
  store.save("alice", bob)
  let early = alice.encrypt(b"early")
  let late = alice.encrypt(b"late")
  assert_eq(store.load("alice").decrypt(late, rng), b"late")
  let snapshot = bob.snapshot()
  let restored = @session.Session::restore(snapshot)
  assert_eq(restored.snapshot(), snapshot)
  assert_eq(restored.decrypt(early, rng), b"early")
  assert_eq(alice.decrypt(restored.encrypt(b"hi Alice"), rng), b"hi Alice")
}
