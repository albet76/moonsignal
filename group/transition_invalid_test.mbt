///|
test "a malformed newer distribution leaves pending keys and the current sender usable" {
  let rng = GroupRng::{ call: 0, }
  let (alice, bob) = group_pair(rng)
  let held = alice.encrypt(b"held", rng)
  ignore(bob.decrypt(alice.encrypt(b"now", rng)))
  let incomplete = { ..alice.distribution(), epoch: 1, chain: b"", }
  expect_error(@crypto.InvalidPreKey, () => bob.install(incomplete))
  assert_eq(bob.skipped_key_count(), 1)
  assert_eq(bob.decrypt(held), b"held")
  assert_eq(bob.decrypt(alice.encrypt(b"still here", rng)), b"still here")
}

///|
test "a packet received before distribution can be retried after installing the epoch" {
  let rng = GroupRng::{ call: 0, }
  let (alice, bob) = group_pair(rng)
  alice.rotate(rng)
  let next = alice.distribution()
  let queued = alice.encrypt(b"queued", rng)
  expect_error(@crypto.InvalidPreKey, () => bob.decrypt(queued))
  bob.install(next)
  assert_eq(bob.decrypt(queued), b"queued")
  expect_error(@crypto.DuplicateMessage(0), () => bob.decrypt(queued))
}

///|
test "a newer chain position alone cannot reset an existing group epoch" {
  let rng = GroupRng::{ call: 0, }
  let (alice, bob) = group_pair(rng)
  let held = alice.encrypt(b"early", rng)
  ignore(bob.decrypt(alice.encrypt(b"middle", rng)))
  let latest = alice.encrypt(b"latest", rng)
  let reissued = alice.distribution()
  expect_error(@crypto.InvalidPreKey, () => bob.install(reissued))
  assert_eq(bob.decrypt(held), b"early")
  assert_eq(bob.decrypt(latest), b"latest")
}

///|
test "a rejoining receiver resumes at a nonzero position in the new epoch" {
  let rng = GroupRng::{ call: 0, }
  let (alice, bob) = group_pair(rng)
  alice.rotate(rng)
  let earlier = alice.encrypt(b"before rejoin", rng)
  bob.install(alice.distribution())
  expect_error(@crypto.DuplicateMessage(0), () => bob.decrypt(earlier))
  assert_eq(bob.decrypt(alice.encrypt(b"after rejoin", rng)), b"after rejoin")
  assert_eq(bob.skipped_key_count(), 0)
}
