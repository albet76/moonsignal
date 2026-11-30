///|
test "initial message, ratchet messages and snapshots are backend stable" {
  let rng : &@crypto.CryptoRng = SessionRng::{ calls: 0, }
  let a = @crypto.DhKeyPair::generate(rng)
  let b = @crypto.DhKeyPair::generate(rng)
  let signed = @crypto.DhKeyPair::generate(rng)
  let keys = @x3dh.ResponderKeys::new(b, 42, signed, rng)
  keys.add_one_time(100, @crypto.DhKeyPair::generate(rng))
  let bundle = keys.bundle(Some(100))
  let (alice, first) = @session.Session::start(
    a,
    b.public,
    bundle,
    b"first",
    rng,
  )
  let (bob, opened) = @session.Session::accept(keys, a.public, first, rng)
  assert_eq(opened, b"first")
  let early = alice.encrypt(b"early")
  let late = alice.encrypt(b"late")
  assert_eq(bob.decrypt(late, rng), b"late")
  let snapshot = bob.snapshot()
  let restored = @session.Session::restore(snapshot)
  assert_eq(restored.decrypt(early, rng), b"early")
  let reply = restored.encrypt(b"reply")
  assert_eq(alice.decrypt(reply, rng), b"reply")
  assert_eq(
    @crypto.sha256(bundle.encode()),
    b"\x07\x3c\xf7\x9c\x37\xa9\x9a\xfe\x26\xe5\x72\xf5\x1e\x1f\x5d\xb3\xa6\xa9\xb6\xb5\x0b\x60\x85\xf9\xd5\x6c\x33\x8c\xad\x47\x40\x82",
  )
  assert_eq(
    @crypto.sha256(first.encode()),
    b"\x87\x34\x1c\x4b\xd0\xa0\x54\xcc\xd4\x46\x2c\x2a\xe7\xad\x14\xd1\xeb\x23\x2c\xd5\x96\x08\x63\x33\xe8\x92\xf6\xe6\x51\x0a\x95\x05",
  )
  assert_eq(
    @crypto.sha256(early.encode()),
    b"\xb4\x2e\xbb\xfc\x38\x6c\xd7\xc2\xaa\xc6\x03\x5f\xb4\x84\x34\x2d\xa2\xf1\x9d\xf5\xca\xeb\x96\xff\x34\xc3\x5e\xbd\xdc\x1f\x5f\x2b",
  )
  assert_eq(
    @crypto.sha256(late.encode()),
    b"\x81\x10\x7f\xe4\x8d\x12\x16\xf8\x11\x34\x40\xf5\x3c\xce\x8f\x2b\xdf\x45\x03\x19\xa2\x7b\x94\x0b\xb2\xfe\x8b\x25\x92\xfb\x5d\x96",
  )
  assert_eq(
    @crypto.sha256(snapshot),
    b"\x64\x92\x3a\xa2\x23\x4b\x21\x09\x80\x0e\x61\x52\x8d\xb3\xef\x39\xed\x44\x79\x7a\x8e\x1c\x98\x49\x96\x2c\xe4\x54\x6b\x1d\x92\x9b",
  )
  assert_eq(
    @crypto.sha256(reply.encode()),
    b"\x60\x9c\xe3\x8a\xc4\x9e\x63\x48\x4f\x21\xa4\x0b\x35\x72\xb4\x8b\x6f\xac\xe1\x71\x41\x19\x01\xd2\xf1\x28\xe9\xff\x60\xaf\x06\x8d",
  )
  assert_eq(
    @crypto.sha256(alice.snapshot()),
    b"\xd7\x5e\x34\xde\x7a\xec\xf7\xa2\x3f\xf4\x8e\xa3\xd1\x3e\x12\x70\x34\x2a\x29\x5c\x16\x18\x89\x1c\x49\xd3\xba\x78\x64\x14\xde\x6b",
  )
}
