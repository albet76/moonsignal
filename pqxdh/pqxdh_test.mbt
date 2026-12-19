///|
struct PqTestRng {
  mut call : Int32
}

///|
impl @crypto.CryptoRng for PqTestRng with fn fill_bytes(self, bytes) {
  self.call += 1
  for i in 0..<bytes.length() {
    bytes[i] = (self.call * 31 + i).to_byte()
  }
}

///|
test "PQXDH 3-DH and 4-DH round-trip both kinds of KEM prekeys" {
  let rng : &@crypto.CryptoRng = PqTestRng::{ call: 0, }
  let alice = @crypto.DhKeyPair::generate(rng)
  let bob = @crypto.DhKeyPair::generate(rng)
  let curve = @x3dh.ResponderKeys::new(
    bob,
    10,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  curve.add_one_time(11, @crypto.DhKeyPair::generate(rng))
  let keys = @pqxdh.ResponderKeys::new(curve, 21, rng)
  keys.add_one_time(22, rng)
  curve.add_one_time(12, @crypto.DhKeyPair::generate(rng))
  keys.add_one_time(23, rng)
  for
    picked in [
      (None, None),
      (Some(11), None),
      (None, Some(22)),
      (Some(12), Some(23)),
    ] {
    let (curve_id, kem_id) = picked
    let bundle = @pqxdh.Bundle::decode(keys.bundle(curve_id, kem_id).encode())
    let (out, message) = @pqxdh.initiate(alice, bundle, rng)
    let decoded = @pqxdh.Initial::decode(message.encode())
    assert_eq(keys.respond(decoded), out)
    assert_eq(
      out.associated_data,
      @wire.encode_public(alice.public) + @wire.encode_public(bob.public),
    )
    keys.consume_one_time(decoded)
  }
}
