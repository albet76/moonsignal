///|
/// Retain the exact temporary buffer to observe cleanup after a partial fill.
struct PartialSource {
  mut held : FixedArray[Byte]?
}

///|
impl @crypto.CryptoRng for PartialSource with fn fill_bytes(self, buffer) {
  self.held = Some(buffer)
  for i in 0..<(buffer.length() / 2) {
    buffer[i] = b'x'
  }
  raise @crypto.InvalidPreKey
}

///|
test "a failed partial entropy read clears its temporary bytes before returning" {
  let source = PartialSource::{ held: None, }
  expect_error(@crypto.InvalidPreKey, () => @crypto.DhKeyPair::generate(source))
  guard source.held is Some(buffer) else { fail("missing random request") }
  assert_eq(buffer.length(), 32)
  for byte in buffer {
    assert_eq(byte, b'\x00')
  }
}

///|
test "a malformed full-length ML-KEM key is rejected before asking for entropy" {
  let source = PartialSource::{ held: None, }
  let malformed = Bytes::make(@crypto.mlkem1024_public_size, b'\xff')
  expect_error(@crypto.InvalidPublicKey, () => {
    @crypto.mlkem1024_encapsulate(malformed, source)
  })
  assert_true(source.held is None)
}

///|
test "ML-KEM encapsulation propagates entropy failure and can be retried" {
  let pair = @crypto.MlKem1024KeyPair::generate(FixedNonce::{ })
  let source = PartialSource::{ held: None, }
  expect_error(@crypto.InvalidPreKey, () => {
    @crypto.mlkem1024_encapsulate(pair.public, source)
  })
  guard source.held is Some(buffer) else {
    fail("missing encapsulation request")
  }
  assert_eq(buffer.length(), 32)
  let (packet, secret) = @crypto.mlkem1024_encapsulate(pair.public, FixedNonce::{
  })
  assert_eq(pair.decapsulate(packet), secret)
}

///|
test "XEdDSA verification expects the raw identity key even for a valid signature" {
  let pair = @crypto.DhKeyPair::generate(FixedNonce::{ })
  let signature = @crypto.xeddsa_sign(pair, b"body", FixedNonce::{ })
  assert_true(@crypto.xeddsa_verify(pair.public, b"body", signature))
  assert_false(@crypto.xeddsa_verify(b"\x05" + pair.public, b"body", signature))
  assert_false(
    @crypto.xeddsa_verify(pair.public[:31].to_owned(), b"body", signature),
  )
}

///|
test "a full-width signature with an out-of-range scalar is not a valid signature" {
  let pair = @crypto.DhKeyPair::generate(FixedNonce::{ })
  let valid = @crypto.xeddsa_sign(pair, b"body", FixedNonce::{ })
  let malformed = valid[:32].to_owned() + Bytes::make(32, b'\xff')
  assert_false(@crypto.xeddsa_verify(pair.public, b"body", malformed))
}

///|
test "the XEdDSA verifier rejects a malformed 32-byte identity for a genuine message" {
  let pair = @crypto.DhKeyPair::generate(FixedNonce::{ })
  let valid = @crypto.xeddsa_sign(pair, b"message", FixedNonce::{ })
  let malformed = b"\x02" + Bytes::make(31, b'\x00')
  assert_false(@crypto.xeddsa_verify(malformed, b"message", valid))
}
