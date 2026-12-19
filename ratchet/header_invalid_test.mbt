///|
test "encrypted header and body failures leave the DH ratchet unchanged" {
  let rng : &@crypto.CryptoRng = HeaderRng::{ call: 0, }
  let key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.HeaderRatchet::init_alice(secret, key.public, rng)
  let bob = @ratchet.HeaderRatchet::init_bob(secret, key)
  let message = alice.encrypt(b"first", b"session", rng)
  let before = bob.snapshot()
  let corrupted = Bytes::makei(message.encrypted_header.length(), i => {
    if i == 0 {
      message.encrypted_header[i] ^ b'\x01'
    } else {
      message.encrypted_header[i]
    }
  })
  for
    candidate in [
      { ..message, encrypted_header: corrupted, },
      { ..message, tag: Bytes::make(32, b'\x00'), },
    ] {
    try bob.decrypt(candidate, b"session", rng) catch {
      @crypto.InvalidMac => ()
      _ => fail("expected authentication error")
    } noraise {
      _ => fail("accepted altered message")
    }
    assert_eq(bob.snapshot(), before)
  }
  assert_eq(bob.decrypt(message, b"session", rng), b"first")
  let after = bob.snapshot()
  try bob.decrypt(message, b"session", rng) catch {
    @crypto.DuplicateMessage(0) => ()
    _ => fail("expected replay rejection")
  } noraise {
    _ => fail("accepted replay")
  }
  assert_eq(bob.snapshot(), after)
}
