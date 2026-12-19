///|
struct BenchRng {
  mut state : UInt32
}

///|
impl @crypto.CryptoRng for BenchRng with fn fill_bytes(self, buffer) {
  for i in 0..<buffer.length() {
    self.state = self.state * 1664525U + 1013904223U
    buffer[i] = (self.state >> 24).to_byte()
  }
}

///|
fn deterministic_rng() -> &@crypto.CryptoRng {
  BenchRng::{ state: 17U, }
}

///|
fn setup_curve(
  rng : &@crypto.CryptoRng,
) -> (@crypto.DhKeyPair, @x3dh.ResponderKeys) raise @crypto.SignalError {
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob = @crypto.DhKeyPair::generate(rng)
  let signed = @crypto.DhKeyPair::generate(rng)
  (alice, @x3dh.ResponderKeys::new(bob, 1, signed, rng))
}

///|
test "X3DH 3-DH initiator and responder" (bench : @bench.T) {
  let rng = deterministic_rng()
  let (alice, keys) = setup_curve(rng)
  let bundle = keys.bundle(None)
  bench.bench(
    fn() {
      try {
        let (sender, message) = @x3dh.initiate(alice, bundle, rng)
        bench.keep(sender.secret)
        bench.keep(keys.respond(message).secret)
      } catch {
        _ => abort("X3DH benchmark failed")
      }
    },
    count=40U,
  )
}

///|
test "PQXDH 3-DH with ML-KEM-1024" (bench : @bench.T) {
  let rng = deterministic_rng()
  let (alice, curve) = setup_curve(rng)
  let keys = @pqxdh.ResponderKeys::new(curve, 2, rng)
  let bundle = keys.bundle(None, None)
  bench.bench(
    fn() {
      try {
        let (sender, message) = @pqxdh.initiate(alice, bundle, rng)
        bench.keep(sender.secret)
        bench.keep(keys.respond(message).secret)
      } catch {
        _ => abort("PQXDH benchmark failed")
      }
    },
    count=40U,
  )
}

///|
fn ratchet_pair(
  rng : &@crypto.CryptoRng,
) -> (@ratchet.RatchetState, @ratchet.RatchetState) raise @crypto.SignalError {
  let key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  let sender = @ratchet.RatchetState::init_alice(secret, key.public, rng)
  let receiver = @ratchet.RatchetState::init_bob(secret, key)
  ignore(receiver.decrypt(sender.encrypt(b"opening", b""), b"", rng))
  (sender, receiver)
}

///|
test "Double Ratchet encrypt and decrypt 128 bytes" (bench : @bench.T) {
  let rng = deterministic_rng()
  let (sender, receiver) = ratchet_pair(rng)
  let data = Bytes::make(128, b'\x61')
  bench.bench(
    fn() {
      bench.keep(receiver.decrypt(sender.encrypt(data, b""), b"", rng)) catch {
        _ => abort("Double Ratchet benchmark failed")
      }
    },
    count=80U,
  )
}

///|
test "Double Ratchet restore and skip 100 messages" (bench : @bench.T) {
  let rng = deterministic_rng()
  let (sender, receiver) = ratchet_pair(rng)
  let snapshot = receiver.snapshot()
  let first = sender.encrypt(b"old", b"")
  for _ in 0..<99 {
    ignore(sender.encrypt(b"queued", b""))
  }
  let latest = sender.encrypt(b"latest", b"")
  bench.bench(
    fn() {
      try {
        let restored = @ratchet.RatchetState::restore(snapshot)
        bench.keep(restored.decrypt(latest, b"", rng))
        bench.keep(restored.decrypt(first, b"", rng))
      } catch {
        _ => abort("out-of-order benchmark failed")
      }
    },
    count=40U,
  )
}

///|
test "Sender Keys 128-byte broadcast to three receivers" (bench : @bench.T) {
  let rng = deterministic_rng()
  let group_id = Bytes::make(@wire.group_id_size, b'\x61')
  let sender = @group.Sender::new(group_id, rng)
  let distribution = sender.distribution()
  let receivers = Array::makei(3, _ => {
    @group.Receiver::new(group_id, distribution)
  })
  let data = Bytes::make(128, b'\x61')
  bench.bench(
    fn() {
      try {
        let envelope = sender.encrypt(data, rng)
        for receiver in receivers {
          bench.keep(receiver.decrypt(envelope))
        }
      } catch {
        _ => abort("Sender Keys benchmark failed")
      }
    },
    count=40U,
  )
}
