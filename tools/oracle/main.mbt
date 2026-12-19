///|
struct FixtureRng {}

///|
impl @crypto.CryptoRng for FixtureRng with fn fill_bytes(_, buffer) {
  for i in 0..<buffer.length() {
    buffer[i] = i.to_byte()
  }
}

///|
fn hex(bytes : Bytes) -> String {
  let output = StringBuilder()
  let digits = "0123456789abcdef"
  for byte in bytes {
    let value = byte.to_int()
    output.write_char(digits[value / 16].to_char().unwrap())
    output.write_char(digits[value % 16].to_char().unwrap())
  }
  output.to_string()
}

///|
fn main {
  // Public test inputs used by the independent XEd25519 fixtures.
  for seed in [b'\x91', b'\x11'] {
    let key = @crypto.DhKeyPair::from_secret(Bytes::make(32, seed))
    let message = b"hello"
    let signature = @crypto.xeddsa_sign(key, message, FixtureRng::{ })
    println("xeddsa \{hex(key.public)} \{hex(message)} \{hex(signature)}")
  }

  let alice = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'\x91'))
  let bob = @crypto.DhKeyPair::from_secret(Bytes::make(32, b'\x11'))
  let fingerprint = @wire.SafetyNumber::new(
    b"alice",
    alice.public,
    b"bob",
    bob.public,
  )
  println(
    "fingerprint \{hex(alice.public)} \{hex(bob.public)} \{fingerprint.display()} \{hex(fingerprint.scan_payload())}",
  )
  group_fixture(GroupFixtureRng::{ counter: 0, })
  handshake_fixtures()
  frame_fixtures()
}
