///|
fn[T] expect_error(
  expected : @crypto.SignalError,
  action : () -> T raise @crypto.SignalError,
) -> Unit raise {
  try action() catch {
    error => assert_eq(error, expected)
  } noraise {
    _ => fail("expected a protocol error")
  }
}

///|
test "reader does not advance on an oversized take" {
  let reader = @wire.Reader::new(b"abc")
  expect_error(@crypto.InvalidWireFormat("truncated field"), () => {
    reader.take(2147483647)
  })
  assert_eq(reader.take(3), b"abc")
  reader.finish()
}

///|
test "negative slice length cannot rewind the reader" {
  let reader = @wire.Reader::new(b"ab")
  ignore(reader.byte())
  expect_error(@crypto.InvalidWireFormat("truncated field"), () => {
    reader.take(-1)
  })
  assert_eq(reader.byte(), b'b')
}

///|
test "wire counter rejects values outside signed Int32" {
  let reader = @wire.Reader::new(b"\x80\x00\x00\x00")
  expect_error(@crypto.InvalidWireFormat("counter out of range"), () => {
    reader.counter()
  })
}

///|
test "negative chain positions cannot be serialized" {
  let header = { ..sample_header(), previous: -1, }
  expect_error(@crypto.InvalidWireFormat("negative counter"), () => {
    header.encode()
  })
}

///|
test "public key encoder requires a raw 32-byte key" {
  let prefixed = @wire.encode_public(sample_header().dh)
  expect_error(@crypto.InvalidKeyLength(expected=32, actual=33), () => {
    @wire.encode_public(prefixed)
  })
}

///|
test "wrong public key family is rejected in a ratchet header" {
  let bytes = sample_header().encode()
  expect_error(@crypto.InvalidWireFormat("public key prefix"), () => {
    @wire.SignalHeader::decode(b"\x01\x01\x06" + bytes[3:].to_owned())
  })
}

///|
test "a distribution cannot decode as a prekey bundle" {
  let bytes = distribution().encode()
  expect_error(@crypto.InvalidWireFormat("message type"), () => {
    @wire.PreKeyBundle::decode(bytes)
  })
}

///|
test "standalone header decoding requires end of input" {
  let bytes = sample_body().encode()
  expect_error(@crypto.InvalidWireFormat("trailing bytes"), () => {
    @wire.SignalHeader::decode(bytes)
  })
}

///|
test "short authentication tag cannot be serialized" {
  let msg = { ..sample_body(), tag: Bytes::make(31, b't'), }
  expect_error(@crypto.InvalidWireFormat("tag length"), () => msg.encode())
}

///|
test "declared ciphertext size is checked before reading the body" {
  let header = sample_header().encode()
  for size in [0, 15, @wire.max_ciphertext + 16] {
    let bytes = header + @wire.counter(size)
    expect_error(@crypto.InvalidCiphertext, () => {
      @wire.SignalMessage::decode(bytes)
    })
  }
}

///|
test "a complete signal message cannot have a second appended tag" {
  let body = sample_body()
  let bytes = body.encode() + body.tag
  expect_error(@crypto.InvalidWireFormat("trailing bytes"), () => {
    @wire.SignalMessage::decode(bytes)
  })
}

///|
test "prekey bundle enforces signature width" {
  let key = sample_header().dh
  let bundle : @wire.PreKeyBundle = {
    identity: key,
    signed: { id: 1, key, },
    signature: b"",
    one_time: None,
  }
  expect_error(@crypto.InvalidSignature, () => bundle.encode())
}

///|
test "bundle optional-key flag is a strict boolean" {
  let key = sample_header().dh
  let bundle : @wire.PreKeyBundle = {
    identity: key,
    signed: { id: 1, key, },
    signature: Bytes::make(64, b's'),
    one_time: None,
  }
  let raw = bundle.encode()
  let changed = raw[:raw.length() - 1].to_owned() + b"\x02"
  expect_error(@crypto.InvalidWireFormat("invalid optional prekey flag"), () => {
    @wire.PreKeyBundle::decode(changed)
  })
}

///|
test "prekey initial rejects unknown one-time ID flags" {
  let key = sample_header().dh
  let init : @wire.PreKeyMessage = {
    identity: key,
    ephemeral: key,
    signed_id: 1,
    one_time_id: None,
  }
  let raw = init.encode()
  let changed = raw[:raw.length() - 1].to_owned() + b"\xff"
  expect_error(@crypto.InvalidWireFormat("invalid optional prekey flag"), () => {
    @wire.PreKeyMessage::decode(changed)
  })
}

///|
test "an encrypted header must have its full fixed width" {
  let item = { ..envelope(), encrypted_header: b"", }
  expect_error(@crypto.InvalidWireFormat("encrypted header or tag length"), () => {
    item.encode()
  })
}

///|
test "an encrypted envelope cannot contain a partial CBC block" {
  let item = { ..envelope(), ciphertext: b"x", }
  expect_error(@crypto.InvalidCiphertext, () => item.encode())
}

///|
test "every incomplete encrypted envelope is rejected" {
  let raw = envelope().encode()
  for n in 0..<raw.length() {
    try @wire.HeaderMessage::decode(raw[:n].to_owned()) catch {
      @crypto.InvalidWireFormat(_) => ()
      _ => fail("unexpected framing error")
    } noraise {
      _ => fail("accepted prefix \{n}")
    }
  }
}

///|
test "group distribution requires the entire chain seed" {
  let item = { ..distribution(), chain: b"x", }
  expect_error(@crypto.InvalidPreKey, () => item.encode())
}

///|
test "group distribution decoder rejects an exhausted index" {
  let item = distribution()
  let bytes = b"\x01\x05" +
    item.group_id +
    @wire.counter(item.epoch) +
    @wire.counter(2147483647) +
    item.chain +
    @wire.encode_public(item.signing)
  expect_error(@crypto.InvalidPreKey, () => {
    @wire.SenderKeyDistribution::decode(bytes)
  })
}

///|
test "group ID must be complete before signing" {
  let msg : @wire.GroupMessage = {
    group_id: b"g",
    body: sample_body(),
    signature: b"",
  }
  expect_error(@crypto.InvalidWireFormat("group ID length"), () => {
    msg.signing_input()
  })
}

///|
test "group encoder requires a full signature" {
  let msg : @wire.GroupMessage = {
    group_id: distribution().group_id,
    body: sample_body(),
    signature: b"",
  }
  expect_error(@crypto.InvalidSignature, () => msg.encode())
}

///|
test "group frame cannot end inside its signature" {
  let bytes = b"\x01\x06" + distribution().group_id + b"short"
  expect_error(@crypto.InvalidWireFormat("truncated field"), () => {
    @wire.GroupMessage::decode(bytes)
  })
}

///|
test "safety scan requires the version two prefix" {
  let fp = @wire.SafetyNumber::new(
    b"a",
    sample_header().dh,
    b"b",
    distribution().signing,
  )
  let bytes = b"\x08\x01" + fp.scan_payload()[2:].to_owned()
  expect_error(
    @crypto.InvalidWireFormat("fingerprint scan version or own field"),
    () => fp.matches_scan(bytes),
  )
}

///|
test "safety scan requires a distinct remote field tag" {
  let fp = @wire.SafetyNumber::new(
    b"a",
    sample_header().dh,
    b"b",
    distribution().signing,
  )
  let raw = fp.scan_payload()
  let bytes = raw[:38].to_owned() + b"\x12" + raw[39:].to_owned()
  expect_error(@crypto.InvalidWireFormat("fingerprint scan remote field"), () => {
    fp.matches_scan(bytes)
  })
}
