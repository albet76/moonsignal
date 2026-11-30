///|
pub let max_skip : Int32 = 1000

///|
pub let max_stored_skipped_keys : Int32 = 2000

///|
type SkippedKeyId = (Bytes, Int32)

///|
fn Chain::skip_until(
  self : Chain,
  dh : Bytes,
  until : Int32,
  pending : Array[(SkippedKeyId, Bytes)],
  already_stored : Int32,
) -> Chain raise @crypto.SignalError {
  let count = until - self.index
  guard count >= 0 else { raise @crypto.DuplicateMessage(until) }
  guard count <= max_skip else {
    raise @crypto.MaxSkipExceeded(requested=count, limit=max_skip)
  }
  let total = already_stored + pending.length() + count
  guard total <= max_stored_skipped_keys else {
    raise @crypto.MaxSkipExceeded(
      requested=total,
      limit=max_stored_skipped_keys,
    )
  }
  let mut chain = self
  for i in self.index..<until {
    let (next, message_key) = chain.advance()
    pending.push(((dh, i), message_key))
    chain = next
  }
  chain
}

///|
pub fn RatchetState::skipped_key_count(self : RatchetState) -> Int32 {
  self.skipped.length()
}
