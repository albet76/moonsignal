///|
test "the seed that would initialize xorshift to zero uses a reproducible live stream" {
  // This seed cancels the scenario's XOR mask. Its fallback must behave
  // like state one instead of producing the all-zero xorshift stream.
  let mask = 0x9e3779b9U
  let fallback = @sim.run_scenario(mask)
  assert_eq(fallback, @sim.run_scenario(mask ^ 1U))
  assert_not_eq(fallback, @sim.run_scenario(mask ^ 2U))
}
