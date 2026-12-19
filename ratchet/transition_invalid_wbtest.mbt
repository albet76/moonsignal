///|
fn[T] expect_failure(
  expected : @crypto.SignalError,
  run : () -> T raise @crypto.SignalError,
) -> Unit raise {
  try run() catch {
    actual => assert_eq(actual, expected)
  } noraise {
    _ => fail("expected rejection")
  }
}

///|
fn encrypted_pair(
  rng : &@crypto.CryptoRng,
) -> (HeaderRatchet, HeaderRatchet) raise @crypto.SignalError {
  let key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  (
    HeaderRatchet::init_alice(secret, key.public, rng),
    HeaderRatchet::init_bob(secret, key),
  )
}

///|
test "a restored exhausted send chain resumes only after the next DH step" {
  let rng = PaddingTestRng::{ requests: 0, }
  let shared = @crypto.random_bytes(rng, 32)
  let key = @crypto.DhKeyPair::generate(rng)
  let alice = RatchetState::init_alice(shared, key.public, rng)
  let bob = RatchetState::init_bob(shared, key)
  ignore(bob.decrypt(alice.encrypt(b"opening", b""), b"", rng))
  // Move both test peers to their final position without sending 2^31 packets.
  guard alice.core.sending is Some(send) else { fail("missing sender") }
  guard bob.core.receiving is Some(recv) else { fail("missing receiver") }
  alice.core = { ..alice.core, sending: Some({ ..send, index: 2147483646, }), }
  bob.core = { ..bob.core, receiving: Some({ ..recv, index: 2147483646, }), }
  let last = alice.encrypt(b"last", b"")
  assert_eq(last.header.number, 2147483646)
  assert_eq(bob.decrypt(last, b"", rng), b"last")
  let saved = alice.snapshot()
  let resumed = RatchetState::restore(saved)
  expect_failure(@crypto.InvalidWireFormat("chain counter exhausted"), () => {
    resumed.encrypt(b"wrap", b"")
  })
  assert_eq(resumed.snapshot(), saved)
  ignore(resumed.decrypt(bob.encrypt(b"reply", b""), b"", rng))
  let fresh = resumed.encrypt(b"fresh", b"")
  assert_eq(fresh.header.number, 0)
  assert_eq(fresh.header.previous, 2147483647)
  assert_eq(bob.decrypt(fresh, b"", rng), b"fresh")
}

///|
test "encrypted header counter exhaustion is rejected before a receive chain is created" {
  let rng = PaddingTestRng::{ requests: 0, }
  let (alice, bob) = encrypted_pair(rng)
  guard alice.sending_header is Some(key) else { fail("missing header key") }
  let header : @wire.SignalHeader = {
    dh: alice.state.core.own_key.public,
    previous: 0,
    number: 2147483647,
  }
  let valid = alice.encrypt(b"ok", b"", rng)
  let bad = { ..valid, encrypted_header: encrypt_header(key, header, rng), }
  let saved = bob.snapshot()
  expect_failure(
    @crypto.InvalidWireFormat("encrypted ratchet counter exhausted"),
    () => bob.decrypt(bad, b"", rng),
  )
  assert_eq(bob.snapshot(), saved)
  assert_eq(bob.decrypt(valid, b"", rng), b"ok")
}

///|
test "a first encrypted flight cannot refer to an earlier receive chain" {
  let rng = PaddingTestRng::{ requests: 0, }
  let (alice, bob) = encrypted_pair(rng)
  let original = alice.snapshot()
  alice.state.core = { ..alice.state.core, previous: 1, }
  let bad = alice.encrypt(b"unavailable", b"", rng)
  let before = bob.snapshot()
  expect_failure(
    @crypto.InvalidWireFormat("missing previous receiving chain"),
    () => bob.decrypt(bad, b"", rng),
  )
  assert_eq(bob.snapshot(), before)
  let good = HeaderRatchet::restore(original).encrypt(b"first", b"", rng)
  assert_eq(bob.decrypt(good, b"", rng), b"first")
}

///|
test "a current encrypted header must belong to the current DH chain" {
  let rng = PaddingTestRng::{ requests: 0, }
  let (alice, bob) = encrypted_pair(rng)
  ignore(bob.decrypt(alice.encrypt(b"open", b"", rng), b"", rng))
  let other = HeaderRatchet::restore(alice.snapshot())
  other.state.core = {
    ..other.state.core,
    own_key: @crypto.DhKeyPair::generate(rng),
  }
  let inconsistent = other.encrypt(b"wrong chain", b"", rng)
  let before = bob.snapshot()
  expect_failure(@crypto.InvalidWireFormat("encrypted header chain mismatch"), () => {
    bob.decrypt(inconsistent, b"", rng)
  })
  assert_eq(bob.snapshot(), before)
  assert_eq(
    bob.decrypt(alice.encrypt(b"right chain", b"", rng), b"", rng),
    b"right chain",
  )
}

///|
test "an encrypted snapshot cannot list the next receive position as a skipped key" {
  let rng = PaddingTestRng::{ requests: 0, }
  let (alice, bob) = encrypted_pair(rng)
  ignore(bob.decrypt(alice.encrypt(b"open", b"", rng), b"", rng))
  guard bob.receiving_header is Some(key) else { fail("missing header key") }
  guard bob.state.core.receiving is Some(chain) else { fail("missing chain") }
  bob.state.skipped[(key, chain.index)] = Bytes::make(32, b'x')
  let inconsistent = bob.snapshot()
  expect_failure(@crypto.InvalidWireFormat("future encrypted skipped key"), () => {
    HeaderRatchet::restore(inconsistent)
  })
}

///|
test "encrypted headers require exactly five padding bytes after the encoded header" {
  let rng = PaddingTestRng::{ requests: 0, }
  let (alice, bob) = encrypted_pair(rng)
  guard alice.sending_header is Some(key) else { fail("missing header key") }
  let valid = alice.encrypt(b"valid", b"", rng)
  let (enc, auth) = header_cipher_keys(key)
  let header : @wire.SignalHeader = {
    dh: alice.state.core.own_key.public,
    previous: 0,
    number: 0,
  }
  let iv = @crypto.random_bytes(rng, 16)
  // An authenticated, incorrectly padded encoding from a test peer.
  let encoded = header.encode() + b"\x04\x05\x05\x05\x05"
  let prefix = iv + @crypto.aes256_cbc_encrypt(enc, iv, encoded)
  let bad = {
    ..valid,
    encrypted_header: prefix + @crypto.hmac_sha256(auth, prefix),
  }
  let before = bob.snapshot()
  expect_failure(@crypto.InvalidPadding, () => bob.decrypt(bad, b"", rng))
  assert_eq(bob.snapshot(), before)
  assert_eq(bob.decrypt(valid, b"", rng), b"valid")
}
