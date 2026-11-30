///|
test "message authentication covers each ciphertext, header and AD bit" {
  let key = Bytes::make(32, b'K')
  let header : @wire.SignalHeader = {
    dh: Bytes::make(32, b'k'),
    previous: 2,
    number: 3,
  }
  let msg = @ratchet.encrypt_payload(key, b"hello", b"context", header)
  let encoded = msg.encode()
  for offset in 3..<encoded.length() {
    // The length field belongs to structural validation before MAC verification.
    if offset >= 43 && offset < 47 {
      continue
    }
    for bit in 0..<8 {
      // A set top bit in a counter is rejected by the wire decoder itself.
      if bit == 7 && (offset == 35 || offset == 39) {
        continue
      }
      let changed = Bytes::makei(encoded.length(), i => {
        if i == offset {
          encoded[i] ^ (1 << bit).to_byte()
        } else {
          encoded[i]
        }
      })
      let parsed = @wire.SignalMessage::decode(changed)
      try @ratchet.decrypt_payload(key, parsed, b"context") catch {
        @crypto.InvalidMac => ()
        _ => fail("expected InvalidMac")
      } noraise {
        _ => fail("accepted an unauthenticated bit flip")
      }
    }
  }
  try @ratchet.decrypt_payload(key, msg, b"Context") catch {
    @crypto.InvalidMac => ()
    _ => fail("expected InvalidMac for different associated data")
  } noraise {
    _ => fail("accepted different associated data")
  }
}
