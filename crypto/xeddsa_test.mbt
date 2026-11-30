///|
test "XEd25519 verifies an RFC 8032 Ed25519 signature after key conversion" {
  let montgomery = b"\x25\xc7\x04\xc5\x94\xb8\x8a\xfc\x00\xa7\x6b\x69\xd1\xed\x2b\x98\x4d\x7e\x22\x55\x0f\x3e\xd0\x80\x2d\x04\xfb\xcd\x07\xd3\x8d\x47"
  let signature = b"\x92\xa0\x09\xa9\xf0\xd4\xca\xb8\x72\x0e\x82\x0b\x5f\x64\x25\x40\xa2\xb2\x7b\x54\x16\x50\x3f\x8f\xb3\x76\x22\x23\xeb\xdb\x69\xda\x08\x5a\xc1\xe4\x3e\x15\x99\x6e\x45\x8f\x36\x13\xd0\xf1\x1d\x8c\x38\x7b\x2e\xae\xb4\x30\x2a\xee\xb0\x0d\x29\x16\x12\xbb\x0c\x00"
  assert_true(@crypto.xeddsa_verify(montgomery, b"\x72", signature))
}

///|
struct FixedNonce {}

///|
impl @crypto.CryptoRng for FixedNonce with fn fill_bytes(_, buffer) {
  for i in 0..<buffer.length() {
    buffer[i] = i.to_byte()
  }
}

///|
test "XEd25519 signs with Curve25519 keys" {
  for byte in [b'\x91', b'\x2a'] {
    let pair = @crypto.DhKeyPair::from_secret(Bytes::make(32, byte))
    let signature = @crypto.xeddsa_sign(pair, b"hello", FixedNonce::{ })
    assert_true(@crypto.xeddsa_verify(pair.public, b"hello", signature))
    assert_false(@crypto.xeddsa_verify(pair.public, b"hellp", signature))
    let changed = Bytes::makei(64, i => {
      if i == 3 {
        signature[i] ^ b'\x01'
      } else {
        signature[i]
      }
    })
    assert_false(@crypto.xeddsa_verify(pair.public, b"hello", changed))
  }
}
