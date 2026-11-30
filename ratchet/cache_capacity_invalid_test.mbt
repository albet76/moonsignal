///|
test "the total skipped-key quota spans several receive windows" {
  let rng : &@crypto.CryptoRng = CounterRng::{ call: 0, }
  let shared = Bytes::make(32, b'K')
  let initial = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'R'))
  let alice = @ratchet.RatchetState::init_alice(shared, initial.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, initial)
  let earliest = alice.encrypt(b"first", b"")
  for _ in 1..<@ratchet.max_skip {
    ignore(alice.encrypt(b"", b""))
  }
  let late = alice.encrypt(b"window one", b"")
  assert_eq(bob.decrypt(late, b"", rng), b"window one")
  for _ in 0..<@ratchet.max_skip {
    ignore(alice.encrypt(b"", b""))
  }
  let later = alice.encrypt(b"window two", b"")
  assert_eq(bob.decrypt(later, b"", rng), b"window two")
  assert_eq(bob.skipped_key_count(), @ratchet.max_stored_skipped_keys)
  ignore(alice.encrypt(b"", b""))
  let over_capacity = alice.encrypt(b"fits after removal", b"")
  let before = bob.snapshot()
  try bob.decrypt(over_capacity, b"", rng) catch {
    @crypto.MaxSkipExceeded(_) => ()
    _ => fail("expected total cache quota error")
  } noraise {
    _ => fail("allowed more skipped keys than the total limit")
  }
  assert_eq(bob.snapshot(), before)
  assert_eq(bob.decrypt(earliest, b"", rng), b"first")
  assert_eq(bob.decrypt(over_capacity, b"", rng), b"fits after removal")
}
