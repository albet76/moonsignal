///|
struct RatchetInvalidRng {
  mut requests : Int32
}

///|
impl @crypto.CryptoRng for RatchetInvalidRng with fn fill_bytes(self, buffer) {
  self.requests += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.requests * 71 + i).to_byte()
  }
}

///|
test "failed MAC cannot consume an inbound message, even on a new DH chain" {
  let source : RatchetInvalidRng = { requests: 0, }
  let rng : &@crypto.CryptoRng = source
  let shared = Bytes::make(32, b'K')
  let initial = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'R'))
  let alice = @ratchet.RatchetState::init_alice(shared, initial.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, initial)
  for _ in 0..<2 {
    let valid = alice.encrypt(b"one", b"context")
    let before = source.requests
    let invalid = { ..valid, tag: b"wrong tag", }
    try bob.decrypt(invalid, b"context", rng) catch {
      @crypto.InvalidMac => ()
      _ => fail("expected InvalidMac")
    } noraise {
      _ => fail("accepted forged tag")
    }
    assert_eq(source.requests, before)
    assert_eq(bob.decrypt(valid, b"context", rng), b"one")
  }
}
