///|
/// Feed a known-good and a structurally invalid observation into the
/// simulator's rejection check. Neither should count as a successful
/// duplicate or authentication test.
fn observer_fixture(
  rng : &@crypto.CryptoRng,
) -> (@ratchet.RatchetState, @wire.SignalMessage) raise @crypto.SignalError {
  let key = @crypto.DhKeyPair::generate(rng)
  let shared = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.RatchetState::init_alice(shared, key.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, key)
  (bob, alice.encrypt(b"first", b"simulation"))
}

///|
test "the simulation detects a first delivery mislabeled as a replay" {
  let rng = TestRandom::{ word: 41U, }
  let (bob, first) = observer_fixture(rng)
  try rejected_unchanged(bob, first, rng) catch {
    @crypto.InvalidWireFormat("simulation accepted a rejected packet") => ()
    _ => fail("the observation error was not reported")
  } noraise {
    _ => fail("counted a first delivery as a rejected replay")
  }
  // The first call really did deliver the message. Only this repeat is a replay.
  rejected_unchanged(bob, first, rng)
}

///|
test "the simulation propagates an unexpected protocol error without counting it as a replay" {
  let rng = TestRandom::{ word: 73U, }
  let (bob, first) = observer_fixture(rng)
  let invalid = { ..first, header: { ..first.header, number: -1, }, }
  let before = bob.snapshot()
  try rejected_unchanged(bob, invalid, rng) catch {
    @crypto.InvalidWireFormat("invalid ratchet counter") => ()
    _ => fail("lost the original invalid-counter diagnostic")
  } noraise {
    _ => fail("unexpected decoder errors must reach the harness")
  }
  assert_eq(bob.snapshot(), before)
  assert_eq(bob.decrypt(first, b"simulation", rng), b"first")
}
