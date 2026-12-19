///|
/// Deterministic fixture input. A fresh digest is used for each RNG request.
struct DeliveryRng {
  mut counter : Int32
}

///|
impl @crypto.CryptoRng for DeliveryRng with fn fill_bytes(self, out) {
  let mut offset = 0
  while offset < out.length() {
    self.counter += 1
    let block = @crypto.sha256(@wire.counter(self.counter))
    for i in 0..<block.length() {
      if offset == out.length() {
        break
      }
      out[offset] = block[i]
      offset += 1
    }
  }
}

///|
/// Exercise the same established header chain in different delivery orders.
/// Starting each receiver at the same checkpoint allows byte-for-byte comparison.
test "800 distinct encrypted delivery and restart schedules converge to ordered state" {
  let rng = DeliveryRng::{ counter: 0, }
  let bob_key = @crypto.DhKeyPair::generate(rng)
  let secret = @crypto.random_bytes(rng, 32)
  let alice = @ratchet.HeaderRatchet::init_alice(secret, bob_key.public, rng)
  let bob = @ratchet.HeaderRatchet::init_bob(secret, bob_key)
  let open = alice.encrypt(b"open", b"ad", rng)
  assert_eq(bob.decrypt(open, b"ad", rng), b"open")
  let start = bob.snapshot()
  let count = 12
  let messages = Array(capacity=count)
  for i in 0..<count {
    let text = @wire.counter(i)
    let raw = alice.encrypt(text, b"ad", rng).encode()
    let packet = @wire.HeaderMessage::decode(raw)
    messages.push(packet)
    assert_eq(bob.decrypt(packet, b"ad", rng), text)
  }
  let ordered = bob.snapshot()
  let seen : Map[Bytes, Bool] = Map([])
  let checkpoints : Map[Int32, Bool] = Map([])
  let mut pending_at_restart = 0
  for seed in 201..<1001 {
    let random = @crypto.sha256(@wire.counter(seed))
    let order = Array::makei(count, i => i)
    for i in 0..<(count - 1) {
      let j = i + random[i].to_int() % (count - i)
      let previous = order[i]
      order[i] = order[j]
      order[j] = previous
    }
    let schedule = Bytes::makei(count, i => order[i].to_byte())
    assert_false(
      seen.contains(schedule),
      msg="duplicate schedule at seed \{seed}",
    )
    seen[schedule] = true
    let checkpoint = 1 + random[count].to_int() % (count - 1)
    checkpoints[checkpoint] = true
    let mut receiver = @ratchet.HeaderRatchet::restore(start)
    for step in 0..<count {
      if step == checkpoint {
        let before = receiver.snapshot()
        if receiver.skipped_key_count() > 0 {
          pending_at_restart += 1
        }
        receiver = @ratchet.HeaderRatchet::restore(before)
        assert_eq(receiver.snapshot(), before, msg="restart at seed \{seed}")
      }
      let i = order[step]
      let actual = receiver.decrypt(messages[i], b"ad", rng)
      assert_eq(
        actual,
        @wire.counter(i),
        msg="delivery \{step} at seed \{seed}",
      )
    }
    assert_eq(receiver.skipped_key_count(), 0)
    assert_eq(receiver.snapshot(), ordered, msg="final state at seed \{seed}")
  }
  assert_eq(seen.length(), 800)
  assert_eq(checkpoints.length(), count - 1)
  // Restart both with and without outstanding skipped keys.
  assert_true(pending_at_restart > 0 && pending_at_restart < seen.length())
}
