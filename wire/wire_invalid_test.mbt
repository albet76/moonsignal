///|
test "wire rejects truncation and unsupported versions" {
  let message : @wire.SignalMessage = {
    header: { dh: Bytes::make(32, b'a'), previous: 0, number: 0, },
    ciphertext: Bytes::make(16, b'b'),
    tag: Bytes::make(32, b'c'),
  }
  let encoded = message.encode()
  try
    @wire.SignalMessage::decode(encoded[:encoded.length() - 1].to_owned())
  catch {
    @crypto.InvalidWireFormat(_) => ()
    _ => fail("expected malformed wire format")
  } noraise {
    _ => fail("accepted truncated tag")
  }
  try @wire.SignalMessage::decode(b"\xff" + encoded[1:].to_owned()) catch {
    @crypto.UnsupportedVersion(b'\xff') => ()
    _ => fail("expected unsupported version")
  } noraise {
    _ => fail("accepted unsupported version")
  }
}
