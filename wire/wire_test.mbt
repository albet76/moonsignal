///|
test "ratchet message round-trips with typed public key" {
  let message : @wire.SignalMessage = {
    header: { dh: Bytes::make(32, b'a'), previous: 7, number: 23, },
    ciphertext: Bytes::make(16, b'b'),
    tag: Bytes::make(32, b'c'),
  }
  let encoded = message.encode()
  assert_eq(encoded[2], b'\x05')
  assert_eq(@wire.SignalMessage::decode(encoded), message)
}

///|
test "prekey bundle round-trips with and without a one-time key" {
  let key = Bytes::make(32, b'K')
  for one_time in [None, Some(@wire.PublicPreKey::{ id: 42, key, })] {
    let bundle : @wire.PreKeyBundle = {
      identity: key,
      signed: { id: 23, key, },
      signature: Bytes::make(64, b'S'),
      one_time,
    }
    assert_eq(@wire.PreKeyBundle::decode(bundle.encode()), bundle)
  }
}
