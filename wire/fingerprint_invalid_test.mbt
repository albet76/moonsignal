///|
test "safety-number scan rejects trailing bytes" {
  let a = @wire.SafetyNumber::new(
    b"alice",
    Bytes::make(32, b'\x01'),
    b"bob",
    Bytes::make(32, b'\x02'),
  )
  try a.matches_scan(a.scan_payload() + b"\x00") catch {
    @crypto.InvalidWireFormat(_) => ()
    _ => fail("expected invalid scan format")
  } noraise {
    _ => fail("accepted trailing bytes")
  }
}
