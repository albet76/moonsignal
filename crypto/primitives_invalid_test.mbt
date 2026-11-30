///|
test "X25519 refuses low-order peer points" {
  let pair = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'\x11'))
  try pair.agree(Bytes::make(32, b'\x00')) catch {
    @crypto.InvalidPublicKey => ()
    _ => fail("expected InvalidPublicKey")
  } noraise {
    _ => fail("accepted low-order point")
  }
}
