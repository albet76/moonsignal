///|
priv struct TestRandom {
  mut word : UInt32
}

///|
fn TestRandom::next(self : TestRandom) -> UInt32 {
  let mut word = self.word
  word = word ^ (word << 13)
  word = word ^ (word >> 17)
  word = word ^ (word << 5)
  self.word = word
  word
}

///|
impl @crypto.CryptoRng for TestRandom with fn fill_bytes(self, bytes) {
  for i in 0..<bytes.length() {
    bytes[i] = self.next().to_byte()
  }
}

///|
fn rejected_unchanged(
  receiver : @ratchet.RatchetState,
  message : @wire.SignalMessage,
  rng : &@crypto.CryptoRng,
) -> Unit raise @crypto.SignalError {
  let before = receiver.snapshot()
  try receiver.decrypt(message, b"simulation", rng) catch {
    @crypto.InvalidMac | @crypto.DuplicateMessage(_) => ()
    other => raise other
  } noraise {
    _ =>
      raise @crypto.InvalidWireFormat("simulation accepted a rejected packet")
  }
  guard receiver.snapshot() == before else {
    raise @crypto.InvalidWireFormat(
      "simulation found an unexpected state change",
    )
  }
}

///|
/// Run a synthetic, reproducible ratchet delivery scenario and return a transcript digest.
pub fn run_scenario(seed : UInt32) -> Bytes raise @crypto.SignalError {
  let word = seed ^ 0x9e3779b9U
  let random = TestRandom::{ word: if word == 0U { 1U } else { word }, }
  let rng : &@crypto.CryptoRng = random
  let bob_key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.RatchetState::init_alice(secret, bob_key.public, rng)
  let bob = @ratchet.RatchetState::init_bob(secret, bob_key)
  let opening = alice.encrypt(b"opening", b"simulation")
  guard bob.decrypt(opening, b"simulation", rng) == b"opening" else {
    raise @crypto.InvalidWireFormat("simulation opening")
  }
  let messages = Array(capacity=8)
  for index in 0..<8 {
    messages.push(alice.encrypt(@wire.counter(index), b"simulation"))
  }
  let scheduled = [0, 1, 2, 3, 4, 5, 6, 7]
  for i in 0..<scheduled.length() {
    let next = i +
      (random.next() % (scheduled.length() - i).reinterpret_as_uint()).reinterpret_as_int()
    let saved = scheduled[i]
    scheduled[i] = scheduled[next]
    scheduled[next] = saved
  }
  let last = messages[7]
  let corrupt_tag = Bytes::makei(last.tag.length(), i => {
    if i == 0 {
      last.tag[i] ^ b'\x01'
    } else {
      last.tag[i]
    }
  })
  rejected_unchanged(bob, { ..last, tag: corrupt_tag, }, rng)
  let mut received = 0
  let mut transcript = b""
  for index in scheduled {
    if index != 7 && random.next() % 5U == 0U {
      continue
    }
    let message = @wire.SignalMessage::decode(messages[index].encode())
    let plaintext = bob.decrypt(message, b"simulation", rng)
    guard plaintext == @wire.counter(index) else {
      raise @crypto.InvalidWireFormat("simulation changed delivered plaintext")
    }
    rejected_unchanged(bob, message, rng)
    received += 1
    transcript = transcript + plaintext + message.tag
  }
  guard bob.skipped_key_count() == messages.length() - received else {
    raise @crypto.InvalidWireFormat(
      "simulation did not retain the expected skipped keys",
    )
  }
  let resumed = @ratchet.RatchetState::restore(bob.snapshot())
  let reply = resumed.encrypt(b"reply", b"simulation")
  guard alice.decrypt(reply, b"simulation", rng) == b"reply" else {
    raise @crypto.InvalidWireFormat("simulation reply after restore")
  }
  let next = alice.encrypt(b"new chain", b"simulation")
  guard resumed.decrypt(next, b"simulation", rng) == b"new chain" else {
    raise @crypto.InvalidWireFormat("simulation next DH chain")
  }
  @crypto.sha256(transcript + resumed.snapshot())
}
