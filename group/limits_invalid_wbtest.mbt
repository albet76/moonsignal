///|
fn[T] expect_failure(
  expected : @crypto.SignalError,
  run : () -> T raise @crypto.SignalError,
) -> Unit raise {
  try run() catch {
    actual => assert_eq(actual, expected)
  } noraise {
    _ => fail("expected rejection")
  }
}

///|
struct LimitRng {
  mut calls : Int32
}

///|
impl @crypto.CryptoRng for LimitRng with fn fill_bytes(self, buffer) {
  self.calls += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.calls * 37 + i).to_byte()
  }
}

///|
fn limit_sender(rng : &@crypto.CryptoRng) -> Sender raise @crypto.SignalError {
  Sender::new(Bytes::make(@wire.group_id_size, b'g'), rng)
}

///|
/// Advance the sender's real chain once per omitted packet. Only delivered
/// packets need a signature, keeping the full-cache test affordable on JS.
fn omit(sender : Sender, count : Int32) -> Unit raise @crypto.SignalError {
  for _ in 0..<count {
    let (next, _) = @ratchet.kdf_ck(sender.chain)
    sender.chain = next
    sender.index += 1
  }
}

///|
test "the last usable group message is deliverable and rotation restores sending" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  alice.index = 2147483646
  let bob = Receiver::new(alice.group_id, alice.distribution())
  let last = alice.encrypt(b"last", rng)
  assert_eq(last.body.header.number, 2147483646)
  assert_eq(bob.decrypt(last), b"last")
  let before = alice.distribution()
  let calls = rng.calls
  expect_failure(@crypto.InvalidWireFormat("group counter exhausted"), () => {
    alice.encrypt(b"overflow", rng)
  })
  assert_eq(alice.distribution(), before)
  assert_eq(rng.calls, calls)
  alice.rotate(rng)
  bob.install(alice.distribution())
  assert_eq(bob.decrypt(alice.encrypt(b"fresh", rng)), b"fresh")
}

///|
test "the final group epoch cannot wrap or consume rotation randomness" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  alice.epoch = 2147483646
  alice.rotate(rng)
  let last = alice.distribution()
  assert_eq(last.epoch, 2147483647)
  let bob = Receiver::new(
    alice.group_id,
    @wire.SenderKeyDistribution::decode(last.encode()),
  )
  let calls = rng.calls
  expect_failure(@crypto.InvalidWireFormat("group epoch exhausted"), () => {
    alice.rotate(rng)
  })
  assert_eq(rng.calls, calls)
  assert_eq(alice.distribution(), last)
  assert_eq(bob.decrypt(alice.encrypt(b"last epoch", rng)), b"last epoch")
}

///|
test "a gap one above the limit becomes admissible after the missing first packet" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  let bob = Receiver::new(alice.group_id, alice.distribution())
  let first = alice.encrypt(b"first", rng)
  omit(alice, @ratchet.max_skip)
  let later = alice.encrypt(b"later", rng)
  let before = bob.chain
  expect_failure(
    @crypto.MaxSkipExceeded(
      requested=@ratchet.max_skip + 1,
      limit=@ratchet.max_skip,
    ),
    () => bob.decrypt(later),
  )
  assert_eq(bob.index, 0)
  assert_eq(bob.chain, before)
  assert_eq(bob.skipped_key_count(), 0)
  assert_eq(bob.decrypt(first), b"first")
  assert_eq(bob.decrypt(later), b"later")
  assert_eq(bob.skipped_key_count(), @ratchet.max_skip)
}

///|
test "a full group cache permits in-order delivery and releases capacity on consumption" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  let bob = Receiver::new(alice.group_id, alice.distribution())
  let earliest = alice.encrypt(b"saved", rng)
  let limit = @ratchet.max_stored_skipped_keys
  omit(alice, @ratchet.max_skip - 1)
  ignore(bob.decrypt(alice.encrypt(b"window", rng)))
  while bob.skipped_key_count() < limit {
    omit(alice, @ratchet.max_skip.min(limit - bob.skipped_key_count()))
    ignore(bob.decrypt(alice.encrypt(b"more", rng)))
  }
  assert_eq(bob.decrypt(alice.encrypt(b"ordered", rng)), b"ordered")
  let delayed = alice.encrypt(b"delayed", rng)
  let blocked = alice.encrypt(b"needs a slot", rng)
  let position = bob.index
  expect_failure(@crypto.MaxSkipExceeded(requested=limit + 1, limit~), () => {
    bob.decrypt(blocked)
  })
  assert_eq(bob.index, position)
  assert_eq(bob.skipped_key_count(), limit)
  assert_eq(bob.decrypt(earliest), b"saved")
  assert_eq(bob.decrypt(blocked), b"needs a slot")
  assert_eq(bob.skipped_key_count(), limit)
  assert_eq(bob.decrypt(delayed), b"delayed")
  assert_eq(bob.skipped_key_count(), limit - 1)
}

///|
test "a signed packet with mismatched chain material commits no pending group keys" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  let bob = Receiver::new(alice.group_id, alice.distribution())
  // Two copies of the same test sender, one initialized with stale chain data.
  let stale : Sender = { ..alice, chain: Bytes::make(32, b'x'), }
  omit(stale, 2)
  let ahead = stale.encrypt(b"stale", rng)
  let before = bob.chain
  expect_failure(@crypto.InvalidMac, () => bob.decrypt(ahead))
  assert_eq(bob.chain, before)
  assert_eq(bob.index, 0)
  assert_eq(bob.skipped_key_count(), 0)
  assert_eq(bob.decrypt(alice.encrypt(b"ok", rng)), b"ok")
}

///|
test "successful signature verification alone cannot consume a delayed group key" {
  let rng = LimitRng::{ calls: 0, }
  let alice = limit_sender(rng)
  let bob = Receiver::new(alice.group_id, alice.distribution())
  let stale : Sender = { ..alice, chain: Bytes::make(32, b'x'), }
  let first = alice.encrypt(b"delayed", rng)
  ignore(bob.decrypt(alice.encrypt(b"next", rng)))
  let wrong = stale.encrypt(b"stale", rng)
  expect_failure(@crypto.InvalidMac, () => bob.decrypt(wrong))
  assert_eq(bob.skipped_key_count(), 1)
  assert_eq(bob.decrypt(first), b"delayed")
  assert_eq(bob.skipped_key_count(), 0)
}
