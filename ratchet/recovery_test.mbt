///|
fn standard_pair(
  rng : &@crypto.CryptoRng,
) -> (@ratchet.RatchetState, @ratchet.RatchetState) raise @crypto.SignalError {
  let bob = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  (
    @ratchet.RatchetState::init_alice(secret, bob.public, rng),
    @ratchet.RatchetState::init_bob(secret, bob),
  )
}

///|
fn private_pair(
  rng : &@crypto.CryptoRng,
) -> (@ratchet.HeaderRatchet, @ratchet.HeaderRatchet) raise @crypto.SignalError {
  let bob = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  (
    @ratchet.HeaderRatchet::init_alice(secret, bob.public, rng),
    @ratchet.HeaderRatchet::init_bob(secret, bob),
  )
}

///|
test "both classic peers can restart before their first packet" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = standard_pair(rng)
  let sender = @ratchet.RatchetState::restore(a.snapshot())
  let receiver = @ratchet.RatchetState::restore(b.snapshot())
  assert_eq(receiver.decrypt(sender.encrypt(b"start", b""), b"", rng), b"start")
}

///|
test "classic snapshots preserve skipped messages from two different chains" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = standard_pair(rng)
  let older = a.encrypt(b"older", b"")
  ignore(b.decrypt(a.encrypt(b"open", b""), b"", rng))
  ignore(a.decrypt(b.encrypt(b"reply", b""), b"", rng))
  let newer = a.encrypt(b"newer", b"")
  ignore(b.decrypt(a.encrypt(b"current", b""), b"", rng))
  let saved = b.snapshot()
  let restored = @ratchet.RatchetState::restore(saved)
  assert_eq(restored.snapshot(), saved)
  assert_eq(restored.skipped_key_count(), 2)
  assert_eq(restored.decrypt(newer, b"", rng), b"newer")
  assert_eq(restored.decrypt(older, b"", rng), b"older")
  assert_eq(restored.skipped_key_count(), 0)
}

///|
test "encrypted headers retain initial send and receive slots after restart" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  let sender = @ratchet.HeaderRatchet::restore(a.snapshot())
  let receiver = @ratchet.HeaderRatchet::restore(b.snapshot())
  let first = sender.encrypt(b"start", b"context", rng)
  assert_eq(receiver.decrypt(first, b"context", rng), b"start")
  let reply = receiver.encrypt(b"ok", b"context", rng)
  assert_eq(sender.decrypt(reply, b"context", rng), b"ok")
}

///|
test "consecutive encrypted headers advance a single receive chain after restore" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  ignore(b.decrypt(a.encrypt(b"first", b"", rng), b"", rng))
  let delayed = a.encrypt(b"late", b"", rng)
  ignore(b.decrypt(a.encrypt(b"third", b"", rng), b"", rng))
  let restored = @ratchet.HeaderRatchet::restore(b.snapshot())
  assert_eq(restored.skipped_key_count(), 1)
  assert_eq(restored.decrypt(delayed, b"", rng), b"late")
  assert_eq(
    restored.decrypt(a.encrypt(b"fourth", b"", rng), b"", rng),
    b"fourth",
  )
  assert_eq(restored.skipped_key_count(), 0)
}

///|
test "encrypted header communication survives repeated directional changes" {
  let rng = HeaderRng::{ call: 0, }
  let (a, b) = private_pair(rng)
  for i in 0..<5 {
    let text = @wire.counter(i)
    let to_b = a.encrypt(text, b"a", rng)
    assert_eq(b.decrypt(to_b, b"a", rng), text)
    let to_a = b.encrypt(text, b"b", rng)
    assert_eq(a.decrypt(to_a, b"b", rng), text)
  }
}
