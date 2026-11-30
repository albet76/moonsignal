///|
struct InvalidTestRng {}

///|
impl @crypto.CryptoRng for InvalidTestRng with fn fill_bytes(_, buffer) {
  for i in 0..<buffer.length() {
    buffer[i] = (i + 31).to_byte()
  }
}

///|
test "X3DH rejects tampered signatures and consumed one-time keys" {
  let alice = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'A'))
  let bob = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'B'))
  let signed = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'S'))
  let opk = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'O'))
  let rng : &@crypto.CryptoRng = InvalidTestRng::{ }
  let keys = @x3dh.ResponderKeys::new(bob, 7, signed, rng)
  keys.add_one_time(8, opk)
  let valid = keys.bundle(Some(8))
  let invalid = { ..valid, signature: Bytes::make(64, b'\x00'), }
  try @x3dh.initiate(alice, invalid, rng) catch {
    @crypto.InvalidSignature => ()
    _ => fail("expected invalid signature")
  } noraise {
    _ => fail("accepted tampered signature")
  }
  let (_, message) = @x3dh.initiate(alice, valid, rng)
  keys.consume_one_time(message)
  try keys.respond(message) catch {
    @crypto.KeyNotFound(8) => ()
    _ => fail("expected missing one-time key")
  } noraise {
    _ => fail("reused one-time key")
  }
}
