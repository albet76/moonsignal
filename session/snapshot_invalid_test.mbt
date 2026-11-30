///|
test "session snapshots reject every truncation and trailing bytes" {
  let rng : &@crypto.CryptoRng = SessionRng::{ calls: 0, }
  let a = @crypto.DhKeyPair::generate(rng)
  let b = @crypto.DhKeyPair::generate(rng)
  let keys = @x3dh.ResponderKeys::new(
    b,
    7,
    @crypto.DhKeyPair::generate(rng),
    rng,
  )
  let (alice, first) = @session.Session::start(
    a,
    b.public,
    keys.bundle(None),
    b"hello",
    rng,
  )
  let bytes = alice.snapshot()
  for length in 0..<bytes.length() {
    try @session.Session::restore(bytes[:length].to_owned()) catch {
      @crypto.InvalidWireFormat(_) => ()
      _ => fail("expected invalid snapshot format")
    } noraise {
      _ => fail("accepted truncated snapshot")
    }
  }
  try @session.Session::restore(bytes + b"\x00") catch {
    @crypto.InvalidWireFormat("trailing bytes") => ()
    _ => fail("expected trailing data error")
  } noraise {
    _ => fail("accepted trailing snapshot data")
  }
  let initial = first.encode()
  for length in 0..<initial.length() {
    try @session.InitialMessage::decode(initial[:length].to_owned()) catch {
      @crypto.InvalidWireFormat(_) => ()
      _ => fail("expected invalid initial message format")
    } noraise {
      _ => fail("accepted truncated initial message")
    }
  }
}
