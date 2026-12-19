///|
struct PaddingTestRng {
  mut requests : Int32
}

///|
impl @crypto.CryptoRng for PaddingTestRng with fn fill_bytes(self, bytes) {
  self.requests += 1
  for i in 0..<bytes.length() {
    bytes[i] = (self.requests * 41 + i).to_byte()
  }
}

///|
test "authenticated invalid padding leaves the entire state unchanged" {
  let rng : &@crypto.CryptoRng = PaddingTestRng::{ requests: 0, }
  let shared = Bytes::make(32, b'S')
  let initial = @crypto.DhKeyPair::generate(rng)
  let alice = RatchetState::init_alice(shared, initial.public, rng)
  let bob = RatchetState::init_bob(shared, initial)
  guard alice.core.sending is Some(chain) else { fail("missing sending chain") }
  let (_, message_key) = chain.advance()
  let valid = alice.encrypt(b"valid", b"context")
  let (enc, mac, iv) = message_keys(message_key)
  let before = bob.snapshot()
  // Check the claimed size and every byte of a nonempty padding suffix.
  for padded in [Bytes::make(16, b'\x00'), Bytes::make(15, b'\x01') + b"\x02"] {
    let ciphertext = @crypto.aes256_cbc_encrypt(enc, iv, padded)
    let tag = @crypto.hmac_sha256(
      mac,
      authentication_input(valid.header, b"context", ciphertext),
    )
    let invalid = { ..valid, ciphertext, tag, }
    try bob.decrypt(invalid, b"context", rng) catch {
      @crypto.InvalidPadding => ()
      _ => fail("expected InvalidPadding")
    } noraise {
      _ => fail("accepted invalid padding")
    }
    assert_eq(bob.snapshot(), before)
  }
  assert_eq(bob.decrypt(valid, b"context", rng), b"valid")
}
