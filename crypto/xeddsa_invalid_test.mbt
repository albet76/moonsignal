///|
test "XEd25519 rejects weak keys and malformed signatures" {
  assert_false(
    @crypto.xeddsa_verify(
      Bytes::make(32, b'\x00'),
      b"",
      Bytes::make(64, b'\x00'),
    ),
  )
  assert_false(
    @crypto.xeddsa_verify(
      Bytes::make(32, b'\xff'),
      b"",
      Bytes::make(64, b'\x00'),
    ),
  )
  assert_false(@crypto.xeddsa_verify(Bytes::make(32, b'\x09'), b"", b"short"))
}
