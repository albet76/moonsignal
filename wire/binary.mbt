///|
/// The first MoonSignal wire version.
pub let wire_version : Byte = 1

///|
pub struct Reader {
  priv input : Bytes
  priv mut offset : Int32
}

///|
pub fn Reader::new(input : Bytes) -> Reader {
  { input, offset: 0, }
}

///|
pub fn Reader::take(
  self : Reader,
  length : Int32,
) -> Bytes raise @crypto.SignalError {
  guard length >= 0 && length <= self.input.length() - self.offset else {
    raise @crypto.InvalidWireFormat("truncated field")
  }
  let value = self.input[self.offset:self.offset + length].to_owned()
  self.offset += length
  value
}

///|
pub fn Reader::byte(self : Reader) -> Byte raise @crypto.SignalError {
  guard self.offset < self.input.length() else {
    raise @crypto.InvalidWireFormat("truncated byte")
  }
  let byte = self.input[self.offset]
  self.offset += 1
  byte
}

///|
pub fn Reader::counter(self : Reader) -> Int32 raise @crypto.SignalError {
  let a = self.byte().to_int()
  let b = self.byte().to_int()
  let c = self.byte().to_int()
  let d = self.byte().to_int()
  guard a < 128 else { raise @crypto.InvalidWireFormat("counter out of range") }
  (a << 24) | (b << 16) | (c << 8) | d
}

///|
pub fn Reader::finish(self : Reader) -> Unit raise @crypto.SignalError {
  guard self.offset == self.input.length() else {
    raise @crypto.InvalidWireFormat("trailing bytes")
  }
}

///|
pub fn counter(value : Int32) -> Bytes raise @crypto.SignalError {
  guard value >= 0 else { raise @crypto.InvalidWireFormat("negative counter") }
  Bytes::makei(4, i => (value >> ((3 - i) * 8)).to_byte())
}

///|
pub fn encode_public(key : Bytes) -> Bytes raise @crypto.SignalError {
  guard key.length() == 32 else {
    raise @crypto.InvalidKeyLength(expected=32, actual=key.length())
  }
  b"\x05" + key
}

///|
fn read_public(reader : Reader) -> Bytes raise @crypto.SignalError {
  guard reader.byte() == b'\x05' else {
    raise @crypto.InvalidWireFormat("public key prefix")
  }
  reader.take(32)
}

///|
fn prefix(kind : Byte) -> Bytes {
  Bytes::makei(2, i => if i == 0 { wire_version } else { kind })
}

///|
fn Reader::prefix(self : Reader, kind : Byte) -> Unit raise @crypto.SignalError {
  let version = self.byte()
  guard version == wire_version else {
    raise @crypto.UnsupportedVersion(version)
  }
  guard self.byte() == kind else {
    raise @crypto.InvalidWireFormat("message type")
  }
}
