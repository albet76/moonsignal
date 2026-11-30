///|
struct TestRng {}

///|
impl @crypto.CryptoRng for TestRng with fn fill_bytes(_, buffer) {
  for i in 0..<buffer.length() {
    buffer[i] = (i + 73).to_byte()
  }
}

///|
test "X3DH 3-DH and 4-DH agree on the secret and associated data" {
  let alice = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'A'))
  let bob = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'B'))
  let signed = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'S'))
  let one_time = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'O'))
  let rng : &@crypto.CryptoRng = TestRng::{ }
  let keys = @x3dh.ResponderKeys::new(bob, 7, signed, rng)
  keys.add_one_time(8, one_time)
  let mut previous_secret = b""
  for id in [None, Some(8)] {
    let (sent, message) = @x3dh.initiate(alice, keys.bundle(id), rng)
    let received = keys.respond(@wire.PreKeyMessage::decode(message.encode()))
    assert_eq(sent, received)
    assert_eq(
      sent.associated_data,
      b"\x05" + alice.public + b"\x05" + bob.public,
    )
    assert_not_eq(sent.secret, previous_secret)
    previous_secret = sent.secret
    keys.consume_one_time(message)
  }
}
