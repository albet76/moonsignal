///|
struct DemoRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for DemoRng with fn fill_bytes(self, bytes) {
  self.call += 1
  for i in 0..<bytes.length() {
    bytes[i] = (self.call * 29 + i).to_byte()
  }
}

///|
fn connect(
  alice : @crypto.DhKeyPair,
  rng : &@crypto.CryptoRng,
) -> (@session.Session, @session.Session) raise @crypto.SignalError {
  let recipient = @crypto.DhKeyPair::generate(rng)
  let prekey = @crypto.DhKeyPair::generate(rng)
  let keys = @x3dh.ResponderKeys::new(recipient, 1, prekey, rng)
  let (sender, first) = @session.Session::start(
    alice,
    recipient.public,
    keys.bundle(None),
    b"group invitation",
    rng,
  )
  let (receiver, _) = @session.Session::accept(keys, alice.public, first, rng)
  (sender, receiver)
}

///|
fn distribute(
  distribution : @wire.SenderKeyDistribution,
  link : (@session.Session, @session.Session),
  rng : &@crypto.CryptoRng,
) -> @wire.SenderKeyDistribution raise @crypto.SignalError {
  let (sender, receiver) = link
  let wrapped = sender.encrypt(distribution.encode())
  @wire.SenderKeyDistribution::decode(receiver.decrypt(wrapped, rng))
}

///|
fn main {
  let rng : &@crypto.CryptoRng = DemoRng::{ call: 0, }
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob_link = connect(alice, rng)
  let carol_link = connect(alice, rng)
  let id = @crypto.random_bytes(rng, @wire.group_id_size)
  let sender = @group.Sender::new(id, rng)
  let bob = @group.Receiver::new(
    id,
    distribute(sender.distribution(), bob_link, rng),
  )
  let carol = @group.Receiver::new(
    id,
    distribute(sender.distribution(), carol_link, rng),
  )
  println(
    "Alice distributed a sender key over separate encrypted sessions to Bob and Carol.",
  )

  let first = sender.encrypt(b"one", rng)
  let second = sender.encrypt(b"two", rng)
  assert_eq(bob.decrypt(second), b"two")
  assert_eq(bob.decrypt(first), b"one")
  assert_eq(carol.decrypt(second), b"two")
  println(
    "Bob decrypted group messages 2 and 1 in that order. Carol also received message 2.",
  )

  sender.rotate(rng)
  bob.install(distribute(sender.distribution(), bob_link, rng))
  let next = sender.encrypt(b"after rotation", rng)
  assert_eq(bob.decrypt(next), b"after rotation")
  println(
    "Alice rotated the sender key after Carol left. Bob decrypted the new message.",
  )
  try carol.decrypt(next) catch {
    @crypto.InvalidPreKey =>
      println("Carol's old sender-key state rejected the new epoch.")
    _ => abort("unexpected group rejection")
  } noraise {
    _ => abort("departed member accepted the new epoch")
  }
}
