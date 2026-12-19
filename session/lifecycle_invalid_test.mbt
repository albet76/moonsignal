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
test "a missing session reports the requested peer" {
  let store : &@session.Store = @session.MemoryStore::new()
  expect_error(@crypto.SessionNotFound("unknown"), () => store.load("unknown"))
}

///|
test "a signed prekey set requires a nonnegative identifier" {
  let p = peers()
  expect_error(@crypto.InvalidPreKey, () => {
    @x3dh.ResponderKeys::new(p.alice, -1, p.bob, p.rng)
  })
}

///|
test "a duplicate curve key ID leaves the original entry intact" {
  let p = peers()
  let original = p.keys.bundle(Some(2))
  expect_error(@crypto.InvalidPreKey, () => p.keys.add_one_time(2, p.alice))
  assert_eq(p.keys.bundle(Some(2)), original)
}

///|
test "a negative signed key ID cannot be initiated from an in-memory bundle" {
  let p = peers()
  let bundle = p.keys.bundle(None)
  let changed = { ..bundle, signed: { ..bundle.signed, id: -1, }, }
  expect_error(@crypto.InvalidPreKey, () => {
    @x3dh.initiate(p.alice, changed, p.rng)
  })
}

///|
test "a negative optional key ID is rejected before session creation" {
  let p = peers()
  let bundle = p.keys.bundle(None)
  let changed = { ..bundle, one_time: Some({ id: -1, key: p.alice.public, }), }
  expect_error(@crypto.InvalidPreKey, () => {
    @x3dh.initiate(p.alice, changed, p.rng)
  })
}

///|
test "a mismatched signed key cannot consume another bundle's one-time key" {
  let p = peers()
  let (_, first) = p.start()
  let wrong = { ..first.prekey, signed_id: 9, }
  expect_error(@crypto.InvalidPreKey, () => p.keys.consume_one_time(wrong))
  ignore(p.keys.bundle(Some(2)))
}

///|
test "KEM prekey signing checks the type prefix" {
  let p = peers()
  let raw = Bytes::make(1 + @crypto.mlkem1024_public_size, b'\x05')
  expect_error(@crypto.InvalidPreKey, () => p.keys.sign_kem_prekey(raw, p.rng))
}

///|
test "classic initiator requires the expected responder identity" {
  let p = peers()
  let bundle = p.keys.bundle(None)
  expect_error(@crypto.InvalidPublicKey, () => {
    @session.Session::start(p.alice, p.alice.public, bundle, b"hi", p.rng)
  })
}

///|
test "classic receiver retains its key on sender identity mismatch" {
  let p = peers()
  let (_, first) = p.start()
  expect_error(@crypto.InvalidPublicKey, () => {
    @session.Session::accept(p.keys, p.bob.public, first, p.rng)
  })
  let (_, text) = @session.Session::accept(p.keys, p.alice.public, first, p.rng)
  assert_eq(text, b"hello")
}

///|
test "classic first message requires both counters to be zero" {
  let p = peers()
  let (_, first) = p.start()
  for (previous, number) in [(1, 0), (0, 1)] {
    let header = { ..first.body.header, previous, number, }
    let bad = { ..first, body: { ..first.body, header, }, }
    expect_error(@crypto.InvalidWireFormat("initial message counters"), () => {
      @session.Session::accept(p.keys, p.alice.public, bad, p.rng)
    })
  }
  ignore(@session.Session::accept(p.keys, p.alice.public, first, p.rng))
}

///|
test "classic initial frame rejects a hybrid magic prefix" {
  expect_error(@crypto.InvalidWireFormat("initial message version"), () => {
    @session.InitialMessage::decode(b"MSP\x01")
  })
}

///|
test "classic initial frame validates the embedded prekey length" {
  let raw = b"MSI\x01" + @wire.counter(74)
  expect_error(@crypto.InvalidWireFormat("initial prekey length"), () => {
    @session.InitialMessage::decode(raw)
  })
}

///|
test "a session cannot be restored from an initial frame" {
  expect_error(@crypto.InvalidWireFormat("session snapshot version"), () => {
    @session.Session::restore(b"MSI\x01")
  })
}

///|
test "both identity prefixes must be present in a restored session" {
  let p = peers()
  let (sender, _) = p.start()
  let raw = sender.snapshot()
  for pos in [4, 37] {
    let changed = raw[:pos].to_owned() + b"\x00" + raw[pos + 1:].to_owned()
    expect_error(@crypto.InvalidWireFormat("session identity prefix"), () => {
      @session.Session::restore(changed)
    })
  }
}

///|
test "a one-time KEM ID cannot shadow the reusable prekey" {
  let p = peers()
  let keys = p.hybrid()
  let before = keys.bundle(None, None)
  expect_error(@crypto.InvalidPreKey, () => keys.add_one_time(3, p.rng))
  assert_eq(keys.bundle(None, None), before)
}

///|
test "a second registration cannot overwrite a published KEM key" {
  let p = peers()
  let keys = p.hybrid()
  let before = keys.bundle(None, Some(4))
  expect_error(@crypto.InvalidPreKey, () => keys.add_one_time(4, p.rng))
  assert_eq(keys.bundle(None, Some(4)), before)
}

///|
test "hybrid initiator checks the trusted responder before sending" {
  let p = peers()
  let bundle = p.hybrid().bundle(None, None)
  expect_error(@crypto.InvalidPublicKey, () => {
    @session.Session::start_pq(p.alice, p.alice.public, bundle, b"hi", p.rng)
  })
}

///|
test "hybrid sender identity mismatch preserves both one-time keys" {
  let p = peers()
  let keys = p.hybrid()
  let first = p.start_pq(keys)
  expect_error(@crypto.InvalidPublicKey, () => {
    @session.Session::accept_pq(keys, p.bob.public, first, p.rng)
  })
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    first,
    p.rng,
  )
  assert_eq(text, b"hello")
}

///|
test "hybrid initial counter errors leave the original frame usable" {
  let p = peers()
  let keys = p.hybrid()
  let first = p.start_pq(keys)
  for (previous, number) in [(1, 0), (0, 1)] {
    let header = { ..first.body.header, previous, number, }
    let bad = { ..first, body: { ..first.body, header, }, }
    expect_error(@crypto.InvalidWireFormat("PQXDH initial message counters"), () => {
      @session.Session::accept_pq(keys, p.alice.public, bad, p.rng)
    })
  }
  ignore(@session.Session::accept_pq(keys, p.alice.public, first, p.rng))
}

///|
test "unknown curve key does not consume the selected KEM prekey" {
  let p = peers()
  let keys = p.hybrid()
  let first = p.start_pq(keys)
  let unknown = { ..first.prekey.prekey, one_time_id: Some(99), }
  let bad = { ..first.prekey, prekey: unknown, }
  expect_error(@crypto.KeyNotFound(99), () => keys.consume_one_time(bad))
  ignore(keys.bundle(Some(2), Some(4)))
}

///|
test "unknown KEM key does not consume the selected curve prekey" {
  let p = peers()
  let keys = p.hybrid()
  let first = p.start_pq(keys)
  let bad = { ..first.prekey, key_id: 99, }
  expect_error(@crypto.KeyNotFound(99), () => keys.consume_one_time(bad))
  ignore(keys.bundle(Some(2), Some(4)))
}

///|
test "hybrid session rejects classic initial framing" {
  expect_error(@crypto.InvalidWireFormat("PQXDH session initial version"), () => {
    @session.PqInitialMessage::decode(b"MSI\x01")
  })
}

///|
test "hybrid session rejects a length without the KEM ciphertext" {
  let raw = b"MSP\x01" + @wire.counter(77)
  expect_error(@crypto.InvalidWireFormat("PQXDH session initial length"), () => {
    @session.PqInitialMessage::decode(raw)
  })
}

///|
test "a hybrid bundle cannot be decoded as a handshake response" {
  expect_error(@crypto.InvalidWireFormat("PQXDH initial version"), () => {
    @pqxdh.Initial::decode(b"MPB\x01")
  })
}

///|
test "hybrid initial checks the size of the embedded curve message" {
  let raw = b"MPI\x01" + @wire.counter(137)
  expect_error(@crypto.InvalidWireFormat("PQXDH initial curve length"), () => {
    @pqxdh.Initial::decode(raw)
  })
}

///|
test "hybrid prekey bundles require their own version" {
  expect_error(@crypto.InvalidWireFormat("PQXDH bundle version"), () => {
    @pqxdh.Bundle::decode(b"MPB\x02")
  })
}

///|
test "a hybrid bundle validates curve length before reading key material" {
  let raw = b"MPB\x01" + @wire.counter(73)
  expect_error(@crypto.InvalidWireFormat("PQXDH curve bundle length"), () => {
    @pqxdh.Bundle::decode(raw)
  })
}

///|
test "a hybrid bundle distinguishes ML-KEM keys from curve keys" {
  let p = peers()
  let curve = p.keys.bundle(None).encode()
  let raw = b"MPB\x01" +
    @wire.counter(curve.length()) +
    curve +
    @wire.counter(3) +
    b"\x05"
  expect_error(@crypto.InvalidWireFormat("ML-KEM-1024 key prefix"), () => {
    @pqxdh.Bundle::decode(raw)
  })
}

///|
test "an incomplete KEM key is rejected at export" {
  let p = peers()
  let original = p.hybrid().bundle(None, None)
  let incomplete = { ..original, public_key: b"", }
  expect_error(
    @crypto.InvalidKeyLength(expected=@crypto.mlkem1024_public_size, actual=0),
    () => incomplete.encode(),
  )
}

///|
test "a hybrid first message cannot serialize a short encapsulation" {
  let p = peers()
  let first = p.start_pq(p.hybrid())
  let bad = { ..first.prekey, ciphertext: b"x", }
  expect_error(
    @crypto.InvalidKeyLength(
      expected=@crypto.mlkem1024_ciphertext_size,
      actual=1,
    ),
    () => bad.encode(),
  )
}
