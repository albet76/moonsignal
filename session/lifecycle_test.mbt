///|
struct Peers {
  rng : &@crypto.CryptoRng
  alice : @crypto.DhKeyPair
  bob : @crypto.DhKeyPair
  keys : @x3dh.ResponderKeys
}

///|
fn peers() -> Peers raise @crypto.SignalError {
  let rng : &@crypto.CryptoRng = SessionRng::{ calls: 0, }
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob = @crypto.DhKeyPair::generate(rng)
  let keys = @x3dh.ResponderKeys::new(
    bob,
    1,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  keys.add_one_time(2, @crypto.DhKeyPair::generate(rng))
  { rng, alice, bob, keys, }
}

///|
fn Peers::start(
  p : Peers,
) -> (@session.Session, @session.InitialMessage) raise @crypto.SignalError {
  @session.Session::start(
    p.alice,
    p.bob.public,
    p.keys.bundle(Some(2)),
    b"hello",
    p.rng,
  )
}

///|
fn Peers::hybrid(p : Peers) -> @pqxdh.ResponderKeys raise @crypto.SignalError {
  let keys = @pqxdh.ResponderKeys::new(p.keys, 3, p.rng)
  keys.add_one_time(4, p.rng)
  keys
}

///|
fn Peers::start_pq(
  p : Peers,
  keys : @pqxdh.ResponderKeys,
) -> @session.PqInitialMessage raise @crypto.SignalError {
  let (_, first) = @session.Session::start_pq(
    p.alice,
    p.bob.public,
    keys.bundle(Some(2), Some(4)),
    b"hello",
    p.rng,
  )
  first
}

///|
test "a custom store interface retrieves independent peer sessions" {
  let p = peers()
  let (alice, first) = p.start()
  let (bob, _) = @session.Session::accept(p.keys, p.alice.public, first, p.rng)
  let store : &@session.Store = @session.MemoryStore::new()
  store.save("bob", alice)
  store.save("alice", bob)
  let packet = store.load("bob").encrypt(b"stored")
  assert_eq(store.load("alice").decrypt(packet, p.rng), b"stored")
}

///|
test "saving a restored session replaces the previous in-memory entry" {
  let p = peers()
  let (sender, _) = p.start()
  let store = @session.MemoryStore::new()
  store.save("bob", sender)
  let restored = @session.Session::restore(sender.snapshot())
  ignore(restored.encrypt(b"next"))
  store.save("bob", restored)
  assert_eq(store.load("bob").snapshot(), restored.snapshot())
  assert_false(sender.snapshot() == restored.snapshot())
}

///|
test "an empty first plaintext still authenticates a one-time handshake" {
  let p = peers()
  let (sender, first) = @session.Session::start(
    p.alice,
    p.bob.public,
    p.keys.bundle(Some(2)),
    b"",
    p.rng,
  )
  let (receiver, plain) = @session.Session::accept(
    p.keys,
    p.alice.public,
    first,
    p.rng,
  )
  assert_eq(plain, b"")
  assert_eq(sender.decrypt(receiver.encrypt(b""), p.rng), b"")
}

///|
test "a fallback PQ prekey supports two separately initiated sessions" {
  let p = peers()
  let keys = p.hybrid()
  let bundle = keys.bundle(None, None)
  for i in 0..<2 {
    let (sender, first) = @session.Session::start_pq(
      p.alice,
      p.bob.public,
      bundle,
      @wire.counter(i),
      p.rng,
    )
    let (receiver, text) = @session.Session::accept_pq(
      keys,
      p.alice.public,
      first,
      p.rng,
    )
    assert_eq(text, @wire.counter(i))
    assert_eq(sender.decrypt(receiver.encrypt(text), p.rng), text)
  }
  assert_eq(keys.bundle(None, None), bundle)
}

///|
test "curve and KEM prekeys have independent identifier spaces" {
  let p = peers()
  let keys = p.hybrid()
  keys.add_one_time(2, p.rng)
  let bundle = keys.bundle(Some(2), Some(2))
  let (_, first) = @session.Session::start_pq(
    p.alice,
    p.bob.public,
    bundle,
    b"both",
    p.rng,
  )
  let (_, text) = @session.Session::accept_pq(
    keys,
    p.alice.public,
    first,
    p.rng,
  )
  assert_eq(text, b"both")
  assert_eq(keys.bundle(None, Some(4)).key_id, 4)
}
