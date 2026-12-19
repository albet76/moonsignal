///|
struct GroupRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for GroupRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 29 + i).to_byte()
  }
}

///|
test "group receives delayed traffic and installs a new sender epoch" {
  let rng : &@crypto.CryptoRng = GroupRng::{ call: 0, }
  let id = @crypto.random_bytes(rng, @wire.group_id_size)
  let sender = @group.Sender::new(id, rng)
  let distribution = @wire.SenderKeyDistribution::decode(
    sender.distribution().encode(),
  )
  let current = @group.Receiver::new(id, distribution)
  let departed = @group.Receiver::new(id, distribution)
  let first = sender.encrypt(b"first", rng)
  let second = sender.encrypt(b"second", rng)
  assert_eq(
    current.decrypt(@wire.GroupMessage::decode(second.encode())),
    b"second",
  )
  assert_eq(current.decrypt(first), b"first")
  assert_eq(departed.decrypt(second), b"second")
  sender.rotate(rng)
  current.install(sender.distribution())
  let rotated = sender.encrypt(b"rotated", rng)
  assert_eq(current.decrypt(rotated), b"rotated")
  try departed.decrypt(rotated) catch {
    @crypto.InvalidPreKey => ()
    _ => fail("expected unknown sender epoch")
  } noraise {
    _ => fail("accepted traffic from an undistributed epoch")
  }
}
