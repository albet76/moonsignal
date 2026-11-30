///|
let snapshot_magic : Bytes = b"MSR\x01"

///|
fn encode_chain(chain : Chain?) -> Bytes raise @crypto.SignalError {
  match chain {
    None => b"\x00"
    Some(chain) => b"\x01" + chain.key + @wire.counter(chain.index)
  }
}

///|
fn read_chain(reader : @wire.Reader) -> Chain? raise @crypto.SignalError {
  match reader.byte() {
    b'\x00' => None
    b'\x01' => Some({ key: reader.take(32), index: reader.counter(), })
    _ => raise @crypto.InvalidWireFormat("chain flag")
  }
}

///|
/// The snapshot contains private keys and requires authenticated, rollback-safe storage.
pub fn RatchetState::snapshot(
  self : RatchetState,
) -> Bytes raise @crypto.SignalError {
  let core = self.core
  let remote = match core.remote {
    None => b"\x00"
    Some(key) => b"\x01" + key
  }
  let head = snapshot_magic +
    core.root +
    core.own_key.secret() +
    remote +
    encode_chain(core.sending) +
    encode_chain(core.receiving) +
    @wire.counter(core.previous) +
    @wire.counter(self.skipped.length())
  let entries = self.skipped.iter().collect()
  entries.sort_by(fn(left, right) {
    let ((left_dh, left_index), _) = left
    let ((right_dh, right_index), _) = right
    let order = left_dh.compare(right_dh)
    if order == 0 {
      left_index.compare(right_index)
    } else {
      order
    }
  })
  let output = @buffer.Buffer(capacity=head.length() + entries.length() * 68)
  output.write_bytesview(head[:])
  for entry in entries {
    let ((dh, index), key) = entry
    output.write_bytesview(dh[:])
    output.write_int_be(index)
    output.write_bytesview(key[:])
  }
  output.to_bytes()
}

///|
pub fn RatchetState::restore(
  data : Bytes,
) -> RatchetState raise @crypto.SignalError {
  let reader = @wire.Reader::new(data)
  guard reader.take(4) == snapshot_magic else {
    raise @crypto.InvalidWireFormat("ratchet snapshot version")
  }
  let root = reader.take(32)
  let own_key = @crypto.DhKeyPair::from_secret(reader.take(32))
  let remote = match reader.byte() {
    b'\x00' => None
    b'\x01' => Some(reader.take(32))
    _ => raise @crypto.InvalidWireFormat("remote key flag")
  }
  let sending = read_chain(reader)
  let receiving = read_chain(reader)
  let previous = reader.counter()
  let count = reader.counter()
  guard count <= max_stored_skipped_keys else {
    raise @crypto.MaxSkipExceeded(
      requested=count,
      limit=max_stored_skipped_keys,
    )
  }
  match (remote, sending, receiving) {
    (None, None, None) | (Some(_), Some(_), None) if previous == 0 && count == 0 =>
      ()
    (Some(_), Some(_), Some(_)) => ()
    _ => raise @crypto.InvalidWireFormat("inconsistent ratchet snapshot")
  }
  let skipped : Map[SkippedKeyId, Bytes] = Map([])
  for _ in 0..<count {
    let dh = reader.take(32)
    let index = reader.counter()
    let key = reader.take(32)
    let id = (dh, index)
    guard index < 2147483647 && !skipped.contains(id) else {
      raise @crypto.InvalidWireFormat("invalid skipped key entry")
    }
    if remote == Some(dh) && receiving is Some(chain) {
      guard index < chain.index else {
        raise @crypto.InvalidWireFormat("future skipped key")
      }
    }
    skipped[id] = key
  }
  reader.finish()
  { core: { root, own_key, remote, sending, receiving, previous, }, skipped, }
}
