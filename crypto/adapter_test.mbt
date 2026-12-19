///|
test "random bytes survive clearing of the temporary buffer" {
  let input = @crypto.random_bytes(FixedNonce::{ }, 4)
  assert_eq(input, b"\x00\x01\x02\x03")
  assert_eq(@crypto.random_bytes(FixedNonce::{ }, 0), b"")
}

///|
test "an exported DH key restores the same identity" {
  let original = @crypto.DhKeyPair::generate(FixedNonce::{ })
  let restored = @crypto.DhKeyPair::from_secret(original.secret())
  assert_eq(restored.public, original.public)
}

///|
test "HKDF-SHA256 allows the exact maximum and preserves the prefix" {
  let max = @crypto.hkdf_sha256(b"input", b"salt", b"context", 8160)
  assert_eq(max.length(), 8160)
  assert_eq(
    max[:33].to_owned(),
    @crypto.hkdf_sha256(b"input", b"salt", b"context", 33),
  )
}

///|
test "HKDF-SHA512 supports a partial block at the maximum boundary" {
  let full = @crypto.hkdf_sha512(b"input", b"salt", b"context", 16320)
  let partial = @crypto.hkdf_sha512(b"input", b"salt", b"context", 16319)
  assert_eq(full.length(), 16320)
  assert_eq(full[:16319].to_owned(), partial)
}

///|
test "ML-KEM-1024 raw adapter agrees after a deterministic seed restore" {
  let rng = FixedNonce::{ }
  let seed = @crypto.random_bytes(rng, 64)
  let original = @crypto.MlKem1024KeyPair::from_seed(seed)
  let (ciphertext, secret) = @crypto.mlkem1024_encapsulate(original.public, rng)
  assert_eq(ciphertext.length(), @crypto.mlkem1024_ciphertext_size)
  assert_eq(secret.length(), 32)
  let restored = @crypto.MlKem1024KeyPair::from_seed(seed)
  assert_eq(restored.decapsulate(ciphertext), secret)
}
