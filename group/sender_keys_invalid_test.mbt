///|
test "group authentication failure does not advance state and replays are rejected" {
  let rng : &@crypto.CryptoRng = GroupRng::{ call: 0, }
  let id = @crypto.random_bytes(rng, @wire.group_id_size)
  let sender = @group.Sender::new(id, rng)
  let receiver = @group.Receiver::new(id, sender.distribution())
  let first = sender.encrypt(b"first", rng)
  let next = sender.encrypt(b"next", rng)
  let altered = { ..next, signature: Bytes::make(64, b'\x00'), }
  try receiver.decrypt(altered) catch {
    @crypto.InvalidSignature => ()
    _ => fail("expected a signature failure")
  } noraise {
    _ => fail("accepted an altered signature")
  }
  assert_eq(receiver.skipped_key_count(), 0)
  assert_eq(receiver.decrypt(next), b"next")
  assert_eq(receiver.skipped_key_count(), 1)
  assert_eq(receiver.decrypt(first), b"first")
  try receiver.decrypt(first) catch {
    @crypto.DuplicateMessage(0) => ()
    _ => fail("expected replay rejection")
  } noraise {
    _ => fail("accepted a replay")
  }
  try receiver.install(sender.distribution()) catch {
    @crypto.InvalidPreKey => ()
    _ => fail("expected stale distribution rejection")
  } noraise {
    _ => fail("reset an existing epoch")
  }
}
