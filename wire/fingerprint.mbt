///|
let scan_prefix : Bytes = b"\x08\x02\x12\x22\x0a\x20"

///|
let scan_remote : Bytes = b"\x1a\x22\x0a\x20"

///|
pub struct SafetyNumber {
  priv own : Bytes
  priv remote : Bytes
}

///|
fn identity_fingerprint(
  id : Bytes,
  public_key : Bytes,
) -> Bytes raise @crypto.SignalError {
  let key = encode_public(public_key)
  let mut digest = b"\x00\x00" + key + id
  for _ in 0..<5200 {
    digest = @crypto.sha512(digest + key)
  }
  digest
}

///|
/// Use the same stable identity identifiers on both peers.
pub fn SafetyNumber::new(
  local_id : Bytes,
  local_key : Bytes,
  remote_id : Bytes,
  remote_key : Bytes,
) -> SafetyNumber raise @crypto.SignalError {
  {
    own: identity_fingerprint(local_id, local_key),
    remote: identity_fingerprint(remote_id, remote_key),
  }
}

///|
fn decimal_fingerprint(bytes : Bytes) -> String {
  let output = StringBuilder(capacity=30)
  for block in 0..<6 {
    let mut value = 0L
    for i in 0..<5 {
      value = (value << 8) | bytes[block * 5 + i].to_int().to_int64()
    }
    let digits = (value % 100000L).to_string()
    for _ in digits.length()..<5 {
      output.write_char('0')
    }
    output.write_string(digits)
  }
  output.to_string()
}

///|
pub fn SafetyNumber::display(self : SafetyNumber) -> String {
  let own = decimal_fingerprint(self.own)
  let remote = decimal_fingerprint(self.remote)
  if own <= remote {
    own + remote
  } else {
    remote + own
  }
}

///|
/// Return version 2 binary data for transport to a QR encoder.
pub fn SafetyNumber::scan_payload(self : SafetyNumber) -> Bytes {
  scan_prefix +
  self.own[:32].to_owned() +
  scan_remote +
  self.remote[:32].to_owned()
}

///|
/// Validate a scan from the other participant.
pub fn SafetyNumber::matches_scan(
  self : SafetyNumber,
  scanned : Bytes,
) -> Bool raise @crypto.SignalError {
  let reader = Reader::new(scanned)
  guard reader.take(scan_prefix.length()) == scan_prefix else {
    raise @crypto.InvalidWireFormat("fingerprint scan version or own field")
  }
  let own = reader.take(32)
  guard reader.take(scan_remote.length()) == scan_remote else {
    raise @crypto.InvalidWireFormat("fingerprint scan remote field")
  }
  let remote = reader.take(32)
  reader.finish()
  @crypto.ct_eq(
    own + remote,
    self.remote[:32].to_owned() + self.own[:32].to_owned(),
  )
}
