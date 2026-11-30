///|
test "skip limits and failed authentication preserve message keys" {
  let rng : &@crypto.CryptoRng = RatchetInvalidRng::{ requests: 0, }
  let shared = Bytes::make(32, b'K')
  let initial = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'R'))
  let alice = @ratchet.RatchetState::init_alice(shared, initial.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, initial)
  let a0 = alice.encrypt(b"0", b"")
  let a1 = alice.encrypt(b"1", b"")
  let too_far = {
    ..a1,
    header: { ..a1.header, number: @ratchet.max_skip + 1, },
  }
  try bob.decrypt(too_far, b"", rng) catch {
    @crypto.MaxSkipExceeded(_) => ()
    _ => fail("expected skip limit")
  } noraise {
    _ => fail("accepted an excessive counter")
  }
  assert_eq(bob.skipped_key_count(), 0)
  assert_eq(bob.decrypt(a1, b"", rng), b"1")
  assert_eq(bob.skipped_key_count(), 1)
  let forged = { ..a0, tag: b"wrong", }
  try bob.decrypt(forged, b"", rng) catch {
    @crypto.InvalidMac => ()
    _ => fail("expected InvalidMac")
  } noraise {
    _ => fail("accepted an unauthenticated skipped message")
  }
  assert_eq(bob.skipped_key_count(), 1)
  assert_eq(bob.decrypt(a0, b"", rng), b"0")
  assert_eq(bob.skipped_key_count(), 0)
  try bob.decrypt(a0, b"", rng) catch {
    @crypto.DuplicateMessage(0) => ()
    _ => fail("expected replay rejection")
  } noraise {
    _ => fail("accepted a replay")
  }
}
