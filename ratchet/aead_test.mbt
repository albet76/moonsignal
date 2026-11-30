///|
test "message KDF separates keys and handles padding boundaries" {
  let key = Bytes::make(32, b'K')
  let (next, message_key) = @ratchet.kdf_ck(key)
  assert_not_eq(next, message_key)
  let header : @wire.SignalHeader = {
    dh: Bytes::make(32, b'k'),
    previous: 1,
    number: 2,
  }
  for length in [0, 1, 15, 16, 17, 32] {
    let plaintext = Bytes::make(length, b'p')
    let msg = @ratchet.encrypt_payload(
      message_key, plaintext, b"context", header,
    )
    assert_eq(msg.ciphertext.length(), (length / 16 + 1) * 16)
    assert_eq(@ratchet.decrypt_payload(message_key, msg, b"context"), plaintext)
  }
}
