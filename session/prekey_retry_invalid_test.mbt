///|
struct InterruptedSource {
  mut calls : Int32
  allow : Int32
}

///|
impl @crypto.CryptoRng for InterruptedSource with fn fill_bytes(self, bytes) {
  self.calls += 1
  guard self.calls <= self.allow else {
    raise @crypto.InvalidWireFormat("test entropy interrupted")
  }
  for i in 0..<bytes.length() {
    bytes[i] = i.to_byte()
  }
}

///|
test "negative fallback key identifiers fail before key generation" {
  let p = peers()
  let source = InterruptedSource::{ calls: 0, allow: 0, }
  expect_error(@crypto.InvalidPreKey, () => {
    @pqxdh.ResponderKeys::new(p.keys, -1, source)
  })
  assert_eq(source.calls, 0)
}

///|
test "a hybrid bundle cannot publish an incomplete KEM signature" {
  let p = peers()
  let original = p.hybrid().bundle(None, None)
  let partial = { ..original, signature: original.signature[:63].to_owned(), }
  expect_error(@crypto.InvalidSignature, () => partial.encode())
}

///|
test "in-memory hybrid bundles reject negative key IDs before drawing ephemeral bytes" {
  let p = peers()
  let bundle = { ..p.hybrid().bundle(None, None), key_id: -1, }
  let source = InterruptedSource::{ calls: 0, allow: 0, }
  expect_error(@crypto.InvalidPreKey, () => {
    @pqxdh.initiate(p.alice, bundle, source)
  })
  assert_eq(source.calls, 0)
}

///|
test "a stale signed key ID cannot start a session or consume the valid curve prekey" {
  let p = peers()
  let (_, first) = p.start()
  let stale = { ..first, prekey: { ..first.prekey, signed_id: 0, }, }
  expect_error(@crypto.InvalidPreKey, () => {
    @session.Session::accept(p.keys, p.alice.public, stale, p.rng)
  })
  let (_, text) = @session.Session::accept(p.keys, p.alice.public, first, p.rng)
  assert_eq(text, b"hello")
}

///|
test "interrupted KEM signing leaves the ID unallocated and retryable" {
  let p = peers()
  let keys = p.hybrid()
  let original = keys.bundle(None, None)
  let source = InterruptedSource::{ calls: 0, allow: 1, }
  expect_error(@crypto.InvalidWireFormat("test entropy interrupted"), () => {
    keys.add_one_time(5, source)
  })
  assert_eq(source.calls, 2)
  expect_error(@crypto.KeyNotFound(5), () => keys.bundle(None, Some(5)))
  assert_eq(keys.bundle(None, None), original)
  keys.add_one_time(5, p.rng)
  let (out, first) = @pqxdh.initiate(p.alice, keys.bundle(None, Some(5)), p.rng)
  assert_eq(keys.respond(first), out)
}

///|
test "classic acceptance can resume after an interrupted responder key refresh" {
  let p = peers()
  let (sender, first) = p.start()
  let source = InterruptedSource::{ calls: 0, allow: 0, }
  expect_error(@crypto.InvalidWireFormat("test entropy interrupted"), () => {
    @session.Session::accept(p.keys, p.alice.public, first, source)
  })
  let (bob, _) = @session.Session::accept(p.keys, p.alice.public, first, p.rng)
  assert_eq(sender.decrypt(bob.encrypt(b"retry"), p.rng), b"retry")
  expect_error(@crypto.KeyNotFound(2), () => p.keys.bundle(Some(2)))
}

///|
test "hybrid acceptance commits both keys only after the responder refresh succeeds" {
  let p = peers()
  let keys = p.hybrid()
  let bundle = keys.bundle(Some(2), Some(4))
  let first = p.start_pq(keys)
  let source = InterruptedSource::{ calls: 0, allow: 0, }
  expect_error(@crypto.InvalidWireFormat("test entropy interrupted"), () => {
    @session.Session::accept_pq(keys, p.alice.public, first, source)
  })
  assert_eq(keys.bundle(Some(2), Some(4)), bundle)
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    first,
    p.rng,
  )
  assert_eq(text, b"hello")
  expect_error(@crypto.KeyNotFound(2), () => p.keys.bundle(Some(2)))
  expect_error(@crypto.KeyNotFound(4), () => keys.bundle(None, Some(4)))
}

///|
test "a concurrent classic acceptance wins the shared curve prekey without losing the KEM key" {
  let p = peers()
  let keys = p.hybrid()
  let hybrid = p.start_pq(keys)
  let (_, classic) = p.start()
  ignore(@session.Session::accept(p.keys, p.alice.public, classic, p.rng))
  expect_error(@crypto.KeyNotFound(2), () => {
    @session.Session::accept_pq(keys, p.alice.public, hybrid, p.rng)
  })
  let fresh = keys.bundle(None, Some(4))
  let (_, retry) = @session.Session::start_pq(
    p.alice,
    p.bob.public,
    fresh,
    b"retry",
    p.rng,
  )
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    retry,
    p.rng,
  )
  assert_eq(text, b"retry")
}

///|
test "competing KEM claims preserve the losing request's distinct curve prekey" {
  let p = peers()
  let keys = p.hybrid()
  p.keys.add_one_time(5, @crypto.DhKeyPair::generate(p.rng))
  let first = p.start_pq(keys)
  let alternate = keys.bundle(Some(5), Some(4))
  let (_, second) = @session.Session::start_pq(
    p.alice,
    p.bob.public,
    alternate,
    b"other",
    p.rng,
  )
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    second,
    p.rng,
  )
  assert_eq(text, b"other")
  expect_error(@crypto.KeyNotFound(4), () => {
    @session.Session::accept_pq(keys, p.alice.public, first, p.rng)
  })
  ignore(p.keys.bundle(Some(2)))
  expect_error(@crypto.KeyNotFound(5), () => p.keys.bundle(Some(5)))
}

///|
test "a failed KEM ciphertext authentication leaves the hybrid initial packet retryable" {
  let p = peers()
  let keys = p.hybrid()
  let original = p.start_pq(keys)
  let altered = {
    ..original.prekey,
    ciphertext: Bytes::make(@crypto.mlkem1024_ciphertext_size, b'\x00'),
  }
  let bad = { ..original, prekey: altered, }
  expect_error(@crypto.InvalidMac, () => {
    @session.Session::accept_pq(keys, p.alice.public, bad, p.rng)
  })
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    original,
    p.rng,
  )
  assert_eq(text, b"hello")
}
