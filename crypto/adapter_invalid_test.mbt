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
test "negative randomness request fails before allocating" {
  expect_error(@crypto.InvalidKeyLength(expected=0, actual=-1), () => {
    @crypto.random_bytes(FixedNonce::{ }, -1)
  })
}

///|
test "private key import validates the secret size" {
  expect_error(@crypto.InvalidKeyLength(expected=32, actual=31), () => {
    @crypto.DhKeyPair::from_secret(Bytes::make(31, b'a'))
  })
}

///|
test "agreement requires a raw public key without its wire prefix" {
  let alice = @crypto.DhKeyPair::generate(FixedNonce::{ })
  let prefixed = b"\x05" + alice.public
  expect_error(@crypto.InvalidKeyLength(expected=32, actual=33), () => {
    alice.agree(prefixed)
  })
}

///|
test "HKDF-SHA256 rejects a 256th expansion block" {
  expect_error(@crypto.InvalidKeyLength(expected=8160, actual=8161), () => {
    @crypto.hkdf_sha256(b"k", b"", b"", 8161)
  })
}

///|
test "HKDF-SHA512 applies its own digest length limit" {
  expect_error(@crypto.InvalidKeyLength(expected=16320, actual=16321), () => {
    @crypto.hkdf_sha512(b"k", b"", b"", 16321)
  })
}

///|
test "CBC import validates the IV size" {
  expect_error(@crypto.InvalidKeyLength(expected=16, actual=0), () => {
    @crypto.aes256_cbc_encrypt(
      Bytes::make(32, b'k'),
      b"",
      Bytes::make(16, b'p'),
    )
  })
}

///|
test "raw CBC decryption requires whole blocks" {
  expect_error(@crypto.InvalidCiphertext, () => {
    @crypto.aes256_cbc_decrypt(
      Bytes::make(32, b'k'),
      Bytes::make(16, b'i'),
      b"partial",
    )
  })
}

///|
test "ML-KEM key generation requires both halves of the seed" {
  expect_error(@crypto.InvalidKeyLength(expected=64, actual=32), () => {
    @crypto.MlKem1024KeyPair::from_seed(Bytes::make(32, b's'))
  })
}

///|
test "ML-KEM encapsulation validates raw public key length" {
  expect_error(
    @crypto.InvalidKeyLength(expected=@crypto.mlkem1024_public_size, actual=0),
    () => @crypto.mlkem1024_encapsulate(b"", FixedNonce::{ }),
  )
}

///|
test "ML-KEM decapsulation rejects a truncated frame" {
  let pair = @crypto.MlKem1024KeyPair::generate(FixedNonce::{ })
  let size = @crypto.mlkem1024_ciphertext_size
  let raw = Bytes::make(size - 1, b'x')
  expect_error(@crypto.InvalidKeyLength(expected=size, actual=size - 1), () => {
    pair.decapsulate(raw)
  })
}
