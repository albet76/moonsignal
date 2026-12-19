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
test "the classic responder must first receive a message" {
  let (_, bob) = standard_pair(HeaderRng::{ call: 0, })
  let before = bob.snapshot()
  expect_error(@crypto.MissingChain, () => bob.encrypt(b"too soon", b""))
  assert_eq(bob.snapshot(), before)
}

///|
test "the encrypted-header responder cannot send before initialization" {
  let rng = HeaderRng::{ call: 0, }
  let (_, bob) = private_pair(rng)
  let before = bob.snapshot()
  expect_error(@crypto.MissingChain, () => bob.encrypt(b"too soon", b"", rng))
  assert_eq(bob.snapshot(), before)
}

///|
test "invalid inbound counters cannot change a classic snapshot" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = standard_pair(rng)
  let message = a.encrypt(b"valid", b"")
  let before = b.snapshot()
  for (number, previous) in [(-1, 0), (2147483647, 0), (0, -1)] {
    let bad = { ..message, header: { ..message.header, number, previous, }, }
    expect_error(@crypto.InvalidWireFormat("invalid ratchet counter"), () => {
      b.decrypt(bad, b"", rng)
    })
    assert_eq(b.snapshot(), before)
  }
  assert_eq(b.decrypt(message, b"", rng), b"valid")
}

///|
test "a new responder cannot skip a nonexistent previous chain" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = standard_pair(rng)
  let msg = a.encrypt(b"first", b"")
  let bad = { ..msg, header: { ..msg.header, previous: 1, }, }
  expect_error(@crypto.InvalidWireFormat("missing previous receiving chain"), () => {
    b.decrypt(bad, b"", rng)
  })
  assert_eq(b.decrypt(msg, b"", rng), b"first")
}

///|
test "an incomplete encrypted header is rejected before state changes" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  let msg = a.encrypt(b"first", b"", rng)
  let bad = { ..msg, encrypted_header: b"", }
  let before = b.snapshot()
  expect_error(@crypto.InvalidWireFormat("encrypted header length"), () => {
    b.decrypt(bad, b"", rng)
  })
  assert_eq(b.snapshot(), before)
  assert_eq(b.decrypt(msg, b"", rng), b"first")
}

///|
test "an encrypted header replay from an old chain preserves its other skipped keys" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  let late = a.encrypt(b"late", b"", rng)
  let seen = a.encrypt(b"seen", b"", rng)
  ignore(b.decrypt(seen, b"", rng))
  ignore(a.decrypt(b.encrypt(b"reply", b"", rng), b"", rng))
  ignore(b.decrypt(a.encrypt(b"current", b"", rng), b"", rng))
  let before = b.snapshot()
  expect_error(@crypto.DuplicateMessage(1), () => b.decrypt(seen, b"", rng))
  assert_eq(b.snapshot(), before)
  assert_eq(b.decrypt(late, b"", rng), b"late")
}

///|
test "a context mismatch cannot consume an encrypted skipped key" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  let delayed = a.encrypt(b"delayed", b"one", rng)
  ignore(b.decrypt(a.encrypt(b"next", b"two", rng), b"two", rng))
  let before = b.snapshot()
  expect_error(@crypto.InvalidMac, () => b.decrypt(delayed, b"two", rng))
  assert_eq(b.snapshot(), before)
  assert_eq(b.decrypt(delayed, b"one", rng), b"delayed")
}

///|
test "classic and encrypted snapshots are distinct formats" {
  let rng = HeaderRng::{ call: 0, }
  let (a, _) = standard_pair(rng)
  let (b, _) = private_pair(rng)
  let classic = a.snapshot()
  let encrypted = b.snapshot()
  expect_error(@crypto.InvalidWireFormat("ratchet snapshot version"), () => {
    @ratchet.RatchetState::restore(encrypted)
  })
  expect_error(
    @crypto.InvalidWireFormat("encrypted ratchet snapshot version"),
    () => @ratchet.HeaderRatchet::restore(classic),
  )
}

///|
/// V1 snapshot prefix ends with the local private key. Optional fields follow.
fn state_prefix() -> Bytes {
  b"MSR\x01" + Bytes::make(64, b'k')
}

///|
test "remote key presence flag is decoded strictly" {
  expect_error(@crypto.InvalidWireFormat("remote key flag"), () => {
    @ratchet.RatchetState::restore(state_prefix() + b"\x02")
  })
}

///|
test "ratchet chain presence flag is decoded strictly" {
  expect_error(@crypto.InvalidWireFormat("chain flag"), () => {
    @ratchet.RatchetState::restore(state_prefix() + b"\x00\x02")
  })
}

///|
test "uninitialized ratchet cannot claim a previous send chain" {
  let raw = state_prefix() +
    b"\x00\x00\x00" +
    @wire.counter(1) +
    @wire.counter(0)
  expect_error(@crypto.InvalidWireFormat("inconsistent ratchet snapshot"), () => {
    @ratchet.RatchetState::restore(raw)
  })
}

///|
test "snapshot skipped-key count is bounded before reading entries" {
  let limit = @ratchet.max_stored_skipped_keys
  let count = limit + 1
  let raw = state_prefix() +
    b"\x00\x00\x00" +
    @wire.counter(0) +
    @wire.counter(count)
  expect_error(@crypto.MaxSkipExceeded(requested=count, limit~), () => {
    @ratchet.RatchetState::restore(raw)
  })
}

///|
fn one_skipped_snapshot() -> Bytes raise @crypto.SignalError {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = standard_pair(rng)
  ignore(a.encrypt(b"delayed", b""))
  ignore(b.decrypt(a.encrypt(b"now", b""), b"", rng))
  b.snapshot()
}

///|
test "duplicate skipped-key entries cannot overwrite one another on restore" {
  let raw = one_skipped_snapshot()
  // The last four-byte count precedes a single (DH, index, key) record.
  let offset = raw.length() - 68
  let entry = raw[offset:].to_owned()
  let twice = raw[:offset - 4].to_owned() + @wire.counter(2) + entry + entry
  expect_error(@crypto.InvalidWireFormat("invalid skipped key entry"), () => {
    @ratchet.RatchetState::restore(twice)
  })
}

///|
test "a future message cannot already be listed as skipped" {
  let raw = one_skipped_snapshot()
  let offset = raw.length() - 36
  let future = raw[:offset].to_owned() +
    @wire.counter(2) +
    raw[offset + 4:].to_owned()
  expect_error(@crypto.InvalidWireFormat("future skipped key"), () => {
    @ratchet.RatchetState::restore(future)
  })
}

///|
test "encrypted snapshots reject unknown key slot encodings" {
  expect_error(@crypto.InvalidWireFormat("header key slot"), () => {
    @ratchet.HeaderRatchet::restore(b"MRH\x01\x02")
  })
}

///|
test "encrypted snapshot size must respect the skipped-key bound" {
  let raw = b"MRH\x01\x00\x00" +
    Bytes::make(64, b'k') +
    @wire.counter(2147483647)
  expect_error(@crypto.InvalidWireFormat("encrypted ratchet snapshot length"), () => {
    @ratchet.HeaderRatchet::restore(raw)
  })
}

///|
test "encrypted snapshot slots must agree with embedded chains" {
  let (sender, _) = standard_pair(HeaderRng::{ call: 0, })
  let state = sender.snapshot()
  let raw = b"MRH\x01\x00\x00" +
    Bytes::make(64, b'k') +
    @wire.counter(state.length()) +
    state
  expect_error(@crypto.InvalidWireFormat("inconsistent header key slots"), () => {
    @ratchet.HeaderRatchet::restore(raw)
  })
}

///|
test "root KDF rejects a short agreement" {
  expect_error(@crypto.InvalidKeyLength(expected=32, actual=1), () => {
    @ratchet.kdf_rk(Bytes::make(32, b'r'), b"x")
  })
}

///|
test "direct payload decryption rejects a partial block" {
  let (sender, _) = standard_pair(HeaderRng::{ call: 0, })
  let original = sender.encrypt(b"test", b"")
  let bad = { ..original, ciphertext: b"x", }
  expect_error(@crypto.InvalidCiphertext, () => {
    @ratchet.decrypt_payload(Bytes::make(32, b'k'), bad, b"")
  })
}
