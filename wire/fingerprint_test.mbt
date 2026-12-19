///|
test "safety numbers agree across peers and match the official libsignal fixture" {
  let alice = b"\x07\x91\xf5\x92\xe9\xfd\xf0\x4d\x44\xd7\xe0\xe2\x35\x00\xb6\xcc\xf0\x35\xbe\x69\x66\x76\x47\x58\x99\x67\xe6\xb6\x12\xa1\x31\x50"
  let bob = b"\x7b\x4e\x90\x9b\xbe\x7f\xfe\x44\xc4\x65\xa2\x20\x03\x7d\x60\x8e\xe3\x58\x97\xd3\x1e\xf9\x72\xf0\x7f\x74\x89\x2c\xb0\xf7\x3f\x13"
  let a = @wire.SafetyNumber::new(b"alice", alice, b"bob", bob)
  let b = @wire.SafetyNumber::new(b"bob", bob, b"alice", alice)
  assert_eq(
    a.display(),
    "144511227685301542301974677959167510759801749967048034334058",
  )
  assert_eq(a.display(), b.display())
  assert_true(a.matches_scan(b.scan_payload()))
  assert_false(a.matches_scan(a.scan_payload()))
  let different = @wire.SafetyNumber::new(b"bob2", bob, b"alice", alice)
  assert_false(a.matches_scan(different.scan_payload()))
}
