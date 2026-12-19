///|
fn group_fixture(rng : &@crypto.CryptoRng) -> Unit raise @crypto.SignalError {
  let id = @crypto.random_bytes(rng, @wire.group_id_size)
  let sender = @group.Sender::new(id, rng)
  let bob = @group.Receiver::new(id, sender.distribution())
  let carol = @group.Receiver::new(id, sender.distribution())
  let first = sender.encrypt(b"one", rng)
  let second = sender.encrypt(b"two", rng)
  let received_second = bob.decrypt(second)
  let received_first = bob.decrypt(first)
  let other_second = carol.decrypt(second)
  sender.rotate(rng)
  bob.install(sender.distribution())
  let next = sender.encrypt(b"rotated", rng)
  let rotated = bob.decrypt(next)
  let rejected = try carol.decrypt(next) catch {
    @crypto.InvalidPreKey => "rejected"
    other => raise other
  } noraise {
    _ => "accepted"
  }
  println(
    "group \{hex(received_second)} \{hex(received_first)} \{hex(other_second)} \{hex(rotated)} \{rejected}",
  )
}

///|
struct GroupFixtureRng {
  mut counter : Int32
}

///|
impl @crypto.CryptoRng for GroupFixtureRng with fn fill_bytes(self, buffer) {
  self.counter += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.counter * 37 + i).to_byte()
  }
}
