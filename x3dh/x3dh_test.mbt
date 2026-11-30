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
  let vectors = [
    (
      None,
      b"\x74\x9d\x46\xd4\x9e\xe5\xe9\x74\x3c\x4d\x6c\x96\x58\x4e\x3f\x54\xc7\x69\xba\xbf\xaa\xe5\xdb\x09\x14\xb8\x6e\x40\xea\x28\x1b\xcc",
    ),
    (
      Some(8),
      b"\x7d\x6a\x32\xbf\x08\x5a\x1c\xdb\xb8\x42\xd4\x9d\x74\x67\xa8\x1b\x46\xe3\x48\x70\x67\xcf\xcb\x58\x98\x55\xf1\x85\xa8\x31\xa1\x7e",
    ),
  ]
  for vector in vectors {
    let (id, expected) = vector
    let (sent, message) = @x3dh.initiate(alice, keys.bundle(id), rng)
    let received = keys.respond(@wire.PreKeyMessage::decode(message.encode()))
    assert_eq(sent, received)
    assert_eq(
      sent.associated_data,
      b"\x05" + alice.public + b"\x05" + bob.public,
    )
    assert_eq(sent.secret, expected)
    keys.consume_one_time(message)
  }
}
