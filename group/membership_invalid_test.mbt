///|
fn[T] expect_error(
  expected : @crypto.SignalError,
  action : () -> T raise @crypto.SignalError,
) -> Unit raise {
  try action() catch {
    error => assert_eq(error, expected)
  } noraise {
    _ => fail("expected a protocol error")
  }
}

///|
struct FailingRandom {
  mut remaining : Int32
}

///|
impl @crypto.CryptoRng for FailingRandom with fn fill_bytes(self, bytes) {
  guard self.remaining > 0 else { raise @crypto.InvalidPreKey }
  self.remaining -= 1
  for i in 0..<bytes.length() {
    bytes[i] = i.to_byte()
  }
}

///|
test "sender rejects an invalid group identifier" {
  expect_error(@crypto.InvalidWireFormat("group ID length"), () => {
    @group.Sender::new(b"short", GroupRng::{ call: 0, })
  })
}

///|
test "a receiver is bound to its expected group at bootstrap" {
  let (sender, _) = group_pair(GroupRng::{ call: 0, })
  let other = Bytes::make(@wire.group_id_size, b'h')
  expect_error(@crypto.InvalidPreKey, () => {
    @group.Receiver::new(other, sender.distribution())
  })
}

///|
test "a distribution for another group does not replace live state" {
  let rng = GroupRng::{ call: 0, }
  let (sender, receiver) = group_pair(rng)
  let other = @group.Sender::new(Bytes::make(@wire.group_id_size, b'h'), rng)
  other.rotate(rng)
  expect_error(@crypto.InvalidPreKey, () => {
    receiver.install(other.distribution())
  })
  assert_eq(receiver.decrypt(sender.encrypt(b"still here", rng)), b"still here")
}

///|
test "another sender in the same group needs its own receiver" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let other = @group.Sender::new(sender.distribution().group_id, rng)
  let msg = other.encrypt(b"other sender", rng)
  expect_error(@crypto.InvalidPreKey, () => bob.decrypt(msg))
  assert_eq(bob.decrypt(sender.encrypt(b"right sender", rng)), b"right sender")
}

///|
test "a late join cannot read packets from before its distribution" {
  let rng = GroupRng::{ call: 0, }
  let (sender, _) = group_pair(rng)
  let old = sender.encrypt(b"before", rng)
  let dist = sender.distribution()
  let receiver = @group.Receiver::new(dist.group_id, dist)
  expect_error(@crypto.DuplicateMessage(0), () => receiver.decrypt(old))
  assert_eq(receiver.decrypt(sender.encrypt(b"after", rng)), b"after")
}

///|
test "rotation discards pending messages from a retired epoch" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let pending = sender.encrypt(b"pending", rng)
  ignore(bob.decrypt(sender.encrypt(b"received", rng)))
  assert_eq(bob.skipped_key_count(), 1)
  sender.rotate(rng)
  bob.install(sender.distribution())
  assert_eq(bob.skipped_key_count(), 0)
  expect_error(@crypto.InvalidPreKey, () => bob.decrypt(pending))
  assert_eq(bob.decrypt(sender.encrypt(b"fresh", rng)), b"fresh")
}

///|
test "a stale distribution cannot roll the receiver back" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let old = sender.distribution()
  sender.rotate(rng)
  bob.install(sender.distribution())
  expect_error(@crypto.InvalidPreKey, () => bob.install(old))
  assert_eq(bob.decrypt(sender.encrypt(b"current", rng)), b"current")
}

///|
test "a bad delayed signature preserves the skipped message key" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let delayed = sender.encrypt(b"later", rng)
  ignore(bob.decrypt(sender.encrypt(b"now", rng)))
  let bad = { ..delayed, signature: b"", }
  expect_error(@crypto.InvalidSignature, () => bob.decrypt(bad))
  assert_eq(bob.skipped_key_count(), 1)
  assert_eq(bob.decrypt(delayed), b"later")
  assert_eq(bob.skipped_key_count(), 0)
}

///|
test "out-of-range group positions do not advance the chain" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let msg = sender.encrypt(b"original", rng)
  for number in [-1, 2147483647] {
    let header = { ..msg.body.header, number, }
    let changed = { ..msg, body: { ..msg.body, header, }, }
    expect_error(@crypto.InvalidWireFormat("group counter out of range"), () => {
      bob.decrypt(changed)
    })
  }
  assert_eq(bob.decrypt(msg), b"original")
}

///|
test "failed random generation during rotation preserves the old distribution" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let original = sender.distribution()
  expect_error(@crypto.InvalidPreKey, () => {
    sender.rotate(FailingRandom::{ remaining: 1, })
  })
  assert_eq(sender.distribution(), original)
  assert_eq(bob.decrypt(sender.encrypt(b"retry", rng)), b"retry")
}

///|
test "failed signing leaves the message counter and chain unchanged" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let original = sender.distribution()
  expect_error(@crypto.InvalidPreKey, () => {
    sender.encrypt(b"first", FailingRandom::{ remaining: 0, })
  })
  assert_eq(sender.distribution(), original)
  assert_eq(bob.decrypt(sender.encrypt(b"first", rng)), b"first")
}
