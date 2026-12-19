///|
test "an oversized nested group body is rejected before decoding the embedded message" {
  let prefix = b"\x01\x06" + Bytes::make(@wire.group_id_size, b'g')
  // 43-byte header, four-byte length, body, 32-byte tag and 64-byte signature.
  let maximum = 43 + 4 + @wire.max_ciphertext + 32 + 64
  let raw = prefix + Bytes::make(maximum + 1, b'\x00')
  expect_error(@crypto.InvalidCiphertext, () => @wire.GroupMessage::decode(raw))
}

///|
test "group delivery does not silently discard bytes between body and signature" {
  let packet : @wire.GroupMessage = {
    group_id: distribution().group_id,
    body: sample_body(),
    signature: Bytes::make(64, b's'),
  }
  let extra = packet.signing_input() + b"\x00" + packet.signature
  expect_error(@crypto.InvalidWireFormat("trailing bytes"), () => {
    @wire.GroupMessage::decode(extra)
  })
}
