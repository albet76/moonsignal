///|
/// Predictable test inputs for the separate Node reference process.
priv struct Sequence {
  offset : Int32
}

///|
impl @crypto.CryptoRng for Sequence with fn fill_bytes(self, buffer) {
  for i in 0..<buffer.length() {
    buffer[i] = (self.offset + i).to_byte()
  }
}

///|
fn fixture_key(byte : Byte) -> @crypto.DhKeyPair raise @crypto.SignalError {
  @crypto.DhKeyPair::from_secret(Bytes::make(32, byte))
}

///|
fn handshake_fixtures() -> Unit raise @crypto.SignalError {
  let rng : &@crypto.CryptoRng = FixtureRng::{ }
  let alice = fixture_key(b'A')
  let bob = fixture_key(b'B')
  let curve = @x3dh.ResponderKeys::new(bob, 1, fixture_key(b'S'), rng)
  curve.add_one_time(2, fixture_key(b'O'))
  let kem = @pqxdh.ResponderKeys::new(curve, 3, rng)
  kem.add_one_time(4, Sequence::{ offset: 64, })
  // Reuse public test bundles across the isolated initiator fixtures only.
  for (count, id) in [(3, None), (4, Some(2))] {
    let (classic, _) = @x3dh.initiate(alice, curve.bundle(id), rng)
    let digest = hex(@crypto.sha256(classic.secret))
    println(
      "handshake \{count} classic \{digest} \{hex(classic.associated_data)}",
    )
    for (mode, kem_id) in [("fallback", None), ("once", Some(4))] {
      let bundle = kem.bundle(id, kem_id)
      let (hybrid, first) = @pqxdh.initiate(alice, bundle, rng)
      let digest = hex(@crypto.sha256(hybrid.secret))
      let ad = hex(hybrid.associated_data)
      let ciphertext = hex(first.ciphertext)
      let public_digest = hex(@crypto.sha256(bundle.public_key))
      println(
        "handshake \{count} \{mode} \{digest} \{ad} \{ciphertext} \{public_digest}",
      )
    }
  }
}

///|
fn frame_fixtures() -> Unit raise @crypto.SignalError {
  let session = @ratchet.RatchetState::init_alice(
    Bytes::make(32, b'R'),
    fixture_key(b'B').public,
    Sequence::{ offset: 96, },
  )
  for size in [0, 1, 15, 16, 17, 31, 32, 127, 128, 129] {
    let message = session.encrypt(
      Bytes::makei(size, i => i.to_byte()),
      b"context",
    )
    println("frame \{size} \{hex(message.encode())}")
  }
}
