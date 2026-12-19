///|
test "two hundred deterministic delivery scenarios preserve ratchet invariants" {
  for seed in 1..<201 {
    try @sim.run_scenario(seed.reinterpret_as_uint()) catch {
      @crypto.InvalidWireFormat(reason) =>
        fail("delivery scenario \{seed}: \{reason}")
      _ => fail("delivery scenario \{seed}: unexpected protocol error")
    } noraise {
      digest => assert_eq(digest.length(), 32)
    }
  }
}

///|
test "delivery scenario seeded transcript is stable" {
  let actual = @sim.run_scenario(42U)
  inspect(
    actual,
    content=(
      #|b"0V\xb7\x99;\xfa\xee\x9dZ8%\xaa4\xeb)\x97\xcc\xbf\xd9\x06@C\xf5[\x88\x0e\xce{\xb6\xfa\x17\x97"
    ),
  )
}
