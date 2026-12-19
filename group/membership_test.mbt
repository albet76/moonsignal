///|
fn group_pair(
  rng : &@crypto.CryptoRng,
) -> (@group.Sender, @group.Receiver) raise @crypto.SignalError {
  let id = Bytes::make(@wire.group_id_size, b'g')
  let sender = @group.Sender::new(id, rng)
  (sender, @group.Receiver::new(id, sender.distribution()))
}

///|
test "a late join starts at the published chain position" {
  let rng = GroupRng::{ call: 0, }
  let (sender, _) = group_pair(rng)
  ignore(sender.encrypt(b"prior", rng))
  let current = sender.distribution()
  assert_eq(current.index, 1)
  let receiver = @group.Receiver::new(current.group_id, current)
  assert_eq(receiver.decrypt(sender.encrypt(b"new", rng)), b"new")
  assert_eq(receiver.skipped_key_count(), 0)
}

///|
test "members can consume the same broadcast in different orders" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let dist = sender.distribution()
  let carol = @group.Receiver::new(dist.group_id, dist)
  let a = sender.encrypt(b"a", rng)
  let b = sender.encrypt(b"b", rng)
  let c = sender.encrypt(b"c", rng)
  assert_eq(bob.decrypt(c), b"c")
  assert_eq(carol.decrypt(a), b"a")
  assert_eq(bob.skipped_key_count(), 2)
  assert_eq(carol.skipped_key_count(), 0)
  assert_eq(bob.decrypt(a), b"a")
  assert_eq(bob.decrypt(b), b"b")
  assert_eq(carol.decrypt(c), b"c")
  assert_eq(carol.decrypt(b), b"b")
  assert_eq(bob.skipped_key_count() + carol.skipped_key_count(), 0)
}

///|
test "a new epoch resets counters and replaces both sender keys" {
  let rng = GroupRng::{ call: 0, }
  let (sender, _) = group_pair(rng)
  ignore(sender.encrypt(b"one", rng))
  let old = sender.distribution()
  sender.rotate(rng)
  let next = sender.distribution()
  assert_eq(next.epoch, old.epoch + 1)
  assert_eq(next.index, 0)
  assert_eq(next.group_id, old.group_id)
  assert_false(next.chain == old.chain)
  assert_false(next.signing == old.signing)
}

///|
test "rejoining after two rotations accepts the newest authenticated distribution" {
  let rng = GroupRng::{ call: 0, }
  let (sender, receiver) = group_pair(rng)
  sender.rotate(rng)
  sender.rotate(rng)
  receiver.install(
    @wire.SenderKeyDistribution::decode(sender.distribution().encode()),
  )
  assert_eq(receiver.decrypt(sender.encrypt(b"back", rng)), b"back")
}

///|
test "an empty group payload survives a full wire round trip" {
  let rng = GroupRng::{ call: 0, }
  let (sender, bob) = group_pair(rng)
  let raw = sender.encrypt(b"", rng).encode()
  assert_eq(bob.decrypt(@wire.GroupMessage::decode(raw)), b"")
}
