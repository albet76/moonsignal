///|
struct PqRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for PqRng with fn fill_bytes(self, buffer) {
  self.call += 1
  for i in 0..<buffer.length() {
    buffer[i] = (self.call * 31 + i).to_byte()
  }
}

///|
test "PQXDH starts an authenticated session and preserves prekeys on failure" {
  let rng : &@crypto.CryptoRng = PqRng::{ call: 0, }
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob = @crypto.DhKeyPair::generate(rng)
  let signed = @crypto.DhKeyPair::generate(rng)
  let curve = @x3dh.ResponderKeys::new(bob, 1, signed, rng)
  curve.add_one_time(2, @crypto.DhKeyPair::generate(rng))
  let keys = @pqxdh.ResponderKeys::new(curve, 3, rng)
  keys.add_one_time(4, rng)
  let (sender, first) = @session.Session::start_pq(
    alice,
    bob.public,
    keys.bundle(Some(2), Some(4)),
    b"first",
    rng,
  )
  let valid = @session.PqInitialMessage::decode(first.encode())
  let altered = {
    ..valid,
    body: { ..valid.body, tag: Bytes::make(32, b'\x00'), },
  }
  try @session.Session::accept_pq(keys, alice.public, altered, rng) catch {
    @crypto.InvalidMac => ()
    _ => fail("expected rejected first-message authentication")
  } noraise {
    _ => fail("accepted an altered first message")
  }
  let (receiver, plaintext) = @session.Session::accept_pq(
    keys,
    alice.public,
    valid,
    rng,
  )
  assert_eq(plaintext, b"first")
  assert_eq(sender.decrypt(receiver.encrypt(b"reply"), rng), b"reply")
  try @session.Session::accept_pq(keys, alice.public, valid, rng) catch {
    @crypto.KeyNotFound(_) => ()
    _ => fail("expected consumed one-time prekey")
  } noraise {
    _ => fail("accepted a replay with consumed prekeys")
  }
}
