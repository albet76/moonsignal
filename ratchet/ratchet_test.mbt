///|
struct CounterRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for CounterRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 37 + i).to_byte()
  }
}

///|
test "Double Ratchet advances through multiple alternating DH steps" {
  let rng : &@crypto.CryptoRng = CounterRng::{ call: 0, }
  let shared = Bytes::make(32, b'K')
  let initial = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'R'))
  let alice = @ratchet.RatchetState::init_alice(shared, initial.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, initial)
  let mut last = initial.public
  for _ in 0..<3 {
    let first = alice.encrypt(b"alice", b"test")
    assert_not_eq(first.header.dh, last)
    assert_eq(first.header.number, 0)
    assert_eq(bob.decrypt(first, b"test", rng), b"alice")
    let second = bob.encrypt(b"bob", b"test")
    assert_eq(second.header.number, 0)
    assert_eq(alice.decrypt(second, b"test", rng), b"bob")
    last = first.header.dh
  }
}
