///|
struct OfflineRandom {}

///|
impl @crypto.CryptoRng for OfflineRandom with fn fill_bytes(_, _) {
  raise @crypto.InvalidPreKey
}

///|
test "an oversized plaintext does not advance the sender past the receiver" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = standard_pair(rng)
  let before = alice.snapshot()
  let too_large = Bytes::make(@wire.max_ciphertext, b'x')
  expect_error(@crypto.InvalidCiphertext, () => alice.encrypt(too_large, b""))
  assert_eq(alice.snapshot(), before)
  let next = alice.encrypt(b"retry", b"")
  assert_eq(next.header.number, 0)
  assert_eq(bob.decrypt(next, b"", rng), b"retry")
}

///|
test "an initiator cannot receive on the responder's original bootstrap key" {
  let rng = HeaderRng::{ call: 0, }
  let bob = @crypto.DhKeyPair::generate(rng)
  let shared = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.RatchetState::init_alice(shared, bob.public, rng)
  let opening = alice.encrypt(b"hello", b"")
  let premature = { ..opening, header: { ..opening.header, dh: bob.public, }, }
  let before = alice.snapshot()
  expect_error(@crypto.MissingChain, () => alice.decrypt(premature, b"", rng))
  assert_eq(alice.snapshot(), before)
  let peer = @ratchet.RatchetState::init_bob(shared, bob)
  ignore(peer.decrypt(opening, b"", rng))
  assert_eq(alice.decrypt(peer.encrypt(b"ok", b""), b"", rng), b"ok")
}

///|
test "a failed DH refresh commits neither skipped keys nor receiver state" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = standard_pair(rng)
  let earlier = alice.encrypt(b"earlier", b"")
  let later = alice.encrypt(b"later", b"")
  let before = bob.snapshot()
  expect_error(@crypto.InvalidPreKey, () => {
    bob.decrypt(later, b"", OfflineRandom::{ })
  })
  assert_eq(bob.snapshot(), before)
  assert_eq(bob.decrypt(later, b"", rng), b"later")
  assert_eq(bob.decrypt(earlier, b"", rng), b"earlier")
}

///|
test "an interrupted header IV request leaves the sending position reusable" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = private_pair(rng)
  let before = alice.snapshot()
  expect_error(@crypto.InvalidPreKey, () => {
    alice.encrypt(b"test", b"", OfflineRandom::{ })
  })
  assert_eq(alice.snapshot(), before)
  let msg = alice.encrypt(b"retry", b"", rng)
  assert_eq(bob.decrypt(msg, b"", rng), b"retry")
  assert_eq(bob.skipped_key_count(), 0)
}

///|
test "a failed encrypted DH turn preserves both old and new pending positions" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = private_pair(rng)
  ignore(bob.decrypt(alice.encrypt(b"open", b"", rng), b"", rng))
  let old = alice.encrypt(b"old", b"", rng)
  ignore(alice.decrypt(bob.encrypt(b"reply", b"", rng), b"", rng))
  let recent = alice.encrypt(b"recent", b"", rng)
  let next = alice.encrypt(b"next", b"", rng)
  let before = bob.snapshot()
  expect_error(@crypto.InvalidPreKey, () => {
    bob.decrypt(next, b"", OfflineRandom::{ })
  })
  assert_eq(bob.snapshot(), before)
  assert_eq(bob.decrypt(next, b"", rng), b"next")
  assert_eq(bob.skipped_key_count(), 2)
  assert_eq(bob.decrypt(old, b"", rng), b"old")
  assert_eq(bob.decrypt(recent, b"", rng), b"recent")
  assert_eq(bob.skipped_key_count(), 0)
}

///|
test "an encrypted replay remains rejected across a receiver restart" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = private_pair(rng)
  let first = alice.encrypt(b"first", b"", rng)
  ignore(bob.decrypt(first, b"", rng))
  let saved = bob.snapshot()
  let resumed = @ratchet.HeaderRatchet::restore(saved)
  expect_error(@crypto.DuplicateMessage(0), () => {
    resumed.decrypt(first, b"", rng)
  })
  assert_eq(resumed.snapshot(), saved)
  let next = alice.encrypt(b"next", b"", rng)
  assert_eq(resumed.decrypt(next, b"", rng), b"next")
}

///|
test "an old header chain is retired after its final delayed message" {
  let rng = HeaderRng::{ call: 0, }
  let (alice, bob) = private_pair(rng)
  let late = alice.encrypt(b"late", b"", rng)
  ignore(bob.decrypt(alice.encrypt(b"seen", b"", rng), b"", rng))
  ignore(alice.decrypt(bob.encrypt(b"reply", b"", rng), b"", rng))
  ignore(bob.decrypt(alice.encrypt(b"new", b"", rng), b"", rng))
  assert_eq(bob.decrypt(late, b"", rng), b"late")
  let saved = bob.snapshot()
  let resumed = @ratchet.HeaderRatchet::restore(saved)
  expect_error(@crypto.InvalidMac, () => resumed.decrypt(late, b"", rng))
  assert_eq(resumed.snapshot(), saved)
}
