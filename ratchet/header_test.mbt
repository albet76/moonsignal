///|
struct HeaderRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for HeaderRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 31 + i).to_byte()
  }
}

///|
test "encrypted headers recover skipped keys from an old chain after restore" {
  let rng : &@crypto.CryptoRng = HeaderRng::{ call: 0, }
  let key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.HeaderRatchet::init_alice(secret, key.public, rng)
  let bob = @ratchet.HeaderRatchet::init_bob(secret, key)
  let delayed = alice.encrypt(b"delayed", b"ad", rng)
  let second = alice.encrypt(b"second", b"ad", rng)
  assert_eq(
    bob.decrypt(@wire.HeaderMessage::decode(second.encode()), b"ad", rng),
    b"second",
  )
  let reply = bob.encrypt(b"reply", b"ad", rng)
  assert_eq(alice.decrypt(reply, b"ad", rng), b"reply")
  assert_eq(
    bob.decrypt(alice.encrypt(b"next chain", b"ad", rng), b"ad", rng),
    b"next chain",
  )
  let restarted = @ratchet.HeaderRatchet::restore(bob.snapshot())
  assert_eq(restarted.decrypt(delayed, b"ad", rng), b"delayed")
  assert_eq(restarted.skipped_key_count(), 0)
}
