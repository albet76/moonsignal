///|
test "PQXDH rejects an altered signature and consumes only selected KEM keys" {
  let rng : &@crypto.CryptoRng = PqTestRng::{ call: 0, }
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob = @crypto.DhKeyPair::generate(rng)
  let curve = @x3dh.ResponderKeys::new(
    bob,
    10,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  let keys = @pqxdh.ResponderKeys::new(curve, 21, rng)
  keys.add_one_time(22, rng)
  let bundle = keys.bundle(None, Some(22))
  try
    @pqxdh.initiate(
      alice,
      { ..bundle, signature: Bytes::make(64, b'\x00'), },
      rng,
    )
  catch {
    @crypto.InvalidSignature => ()
    _ => fail("expected KEM signature failure")
  } noraise {
    _ => fail("accepted an invalid signature")
  }
  let (out, message) = @pqxdh.initiate(alice, bundle, rng)
  let changed = Bytes::makei(message.ciphertext.length(), i => {
    if i == 0 {
      message.ciphertext[i] ^ b'\x01'
    } else {
      message.ciphertext[i]
    }
  })
  assert_not_eq(
    keys.respond({ ..message, ciphertext: changed, }).secret,
    out.secret,
  )
  assert_eq(keys.respond(message), out)
  keys.consume_one_time(message)
  try keys.respond(message) catch {
    @crypto.KeyNotFound(22) => ()
    _ => fail("expected consumed KEM prekey")
  } noraise {
    _ => fail("reused KEM prekey")
  }
  let (fallback, message) = @pqxdh.initiate(alice, keys.bundle(None, None), rng)
  keys.consume_one_time(message)
  assert_eq(keys.respond(message), fallback)
}
