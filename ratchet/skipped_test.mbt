///|
test "late messages decrypt once, even after a DH step" {
  let rng : &@crypto.CryptoRng = CounterRng::{ call: 0, }
  let shared = Bytes::make(32, b'K')
  let initial = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'R'))
  let alice = @ratchet.RatchetState::init_alice(shared, initial.public, rng)
  let bob = @ratchet.RatchetState::init_bob(shared, initial)
  let a0 = alice.encrypt(b"0", b"")
  let a1 = alice.encrypt(b"1", b"")
  let a2 = alice.encrypt(b"2", b"")
  let a3 = alice.encrypt(b"3", b"")
  assert_eq(bob.decrypt(a2, b"", rng), b"2")
  assert_eq(bob.decrypt(a0, b"", rng), b"0")
  let reply = bob.encrypt(b"reply", b"")
  assert_eq(alice.decrypt(reply, b"", rng), b"reply")
  let next = alice.encrypt(b"new chain", b"")
  assert_eq(bob.decrypt(next, b"", rng), b"new chain")
  assert_eq(bob.decrypt(a3, b"", rng), b"3")
  assert_eq(bob.decrypt(a1, b"", rng), b"1")
}
