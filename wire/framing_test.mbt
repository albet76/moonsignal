///|
fn sample_header() -> @wire.SignalHeader {
  { dh: Bytes::make(32, b'a'), previous: 4, number: 6, }
}

///|
fn sample_body() -> @wire.SignalMessage {
  {
    header: sample_header(),
    ciphertext: Bytes::make(16, b'c'),
    tag: Bytes::make(32, b't'),
  }
}

///|
fn distribution() -> @wire.SenderKeyDistribution {
  {
    group_id: Bytes::make(@wire.group_id_size, b'g'),
    epoch: 17,
    index: 2,
    chain: Bytes::make(32, b'c'),
    signing: Bytes::make(32, b's'),
  }
}

///|
fn envelope() -> @wire.HeaderMessage {
  {
    encrypted_header: Bytes::make(@wire.encrypted_header_size, b'h'),
    ciphertext: Bytes::make(32, b'c'),
    tag: Bytes::make(32, b't'),
  }
}

///|
test "counter uses four bytes in network order" {
  assert_eq(@wire.counter(0x01020304), b"\x01\x02\x03\x04")
  let reader = @wire.Reader::new(b"\x00\x00\x00\x00\x7f\xff\xff\xff")
  assert_eq(reader.counter(), 0)
  assert_eq(reader.counter(), 2147483647)
  reader.finish()
}

///|
test "zero length reads are valid before data and at EOF" {
  let reader = @wire.Reader::new(b"z")
  assert_eq(reader.take(0), b"")
  assert_eq(reader.byte(), b'z')
  assert_eq(reader.take(0), b"")
  reader.finish()
}

///|
test "standalone ratchet header preserves both counters in order" {
  let header = sample_header()
  let raw = header.encode()
  assert_eq(raw[35:].to_owned(), b"\x00\x00\x00\x04\x00\x00\x00\x06")
  assert_eq(@wire.SignalHeader::decode(raw), header)
}

///|
test "zero is a present one-time prekey identifier" {
  let init : @wire.PreKeyMessage = {
    identity: Bytes::make(32, b'a'),
    ephemeral: Bytes::make(32, b'b'),
    signed_id: 1,
    one_time_id: Some(0),
  }
  let fallback = { ..init, one_time_id: None, }
  assert_eq(init.encode().length(), fallback.encode().length() + 4)
  assert_eq(@wire.PreKeyMessage::decode(init.encode()), init)
  assert_eq(@wire.PreKeyMessage::decode(fallback.encode()), fallback)
}

///|
test "encrypted header frame separates a two-block body from its tag" {
  let message = envelope()
  assert_eq(@wire.HeaderMessage::decode(message.encode()), message)
}

///|
test "group signature is appended outside the signed frame" {
  let message : @wire.GroupMessage = {
    group_id: distribution().group_id,
    body: sample_body(),
    signature: Bytes::make(64, b's'),
  }
  assert_eq(
    message.signing_input(),
    b"\x01\x06" + message.group_id + message.body.encode(),
  )
  assert_eq(message.encode(), message.signing_input() + message.signature)
}

///|
test "a distribution can carry the last usable chain index" {
  let item = { ..distribution(), index: 2147483646, }
  assert_eq(@wire.SenderKeyDistribution::decode(item.encode()), item)
}
