///|
test "failed initial authentication preserves the one-time prekey" {
  let rng : &@crypto.CryptoRng = SessionRng::{ calls: 0, }
  let a = @crypto.DhKeyPair::generate(rng)
  let b = @crypto.DhKeyPair::generate(rng)
  let keys = @x3dh.ResponderKeys::new(
    b,
    7,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  keys.add_one_time(8, @crypto.DhKeyPair::generate(rng))
  let (_, first) = @session.Session::start(
    a,
    b.public,
    keys.bundle(Some(8)),
    b"hello",
    rng,
  )
  let forged = { ..first, body: { ..first.body, tag: b"wrong", }, }
  try @session.Session::accept(keys, a.public, forged, rng) catch {
    @crypto.InvalidMac => ()
    _ => fail("expected initial tag failure")
  } noraise {
    _ => fail("accepted forged initial message")
  }
  let (_, plaintext) = @session.Session::accept(keys, a.public, first, rng)
  assert_eq(plaintext, b"hello")
  try @session.Session::accept(keys, a.public, first, rng) catch {
    @crypto.KeyNotFound(8) => ()
    _ => fail("expected one-time key consumption")
  } noraise {
    _ => fail("accepted reused initial message")
  }
}
