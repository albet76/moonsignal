///|
pub let encrypted_header_size : Int32 = 96

///|
pub fn SignalHeader::decode(
  data : Bytes,
) -> SignalHeader raise @crypto.SignalError {
  let reader = Reader::new(data)
  reader.prefix(b'\x01')
  let dh = read_public(reader)
  let previous = reader.counter()
  let number = reader.counter()
  reader.finish()
  { dh, previous, number, }
}

///|
#derive(Debug, Eq)
pub(all) struct HeaderMessage {
  encrypted_header : Bytes
  ciphertext : Bytes
  tag : Bytes
}

///|
pub fn HeaderMessage::encode(
  self : HeaderMessage,
) -> Bytes raise @crypto.SignalError {
  guard self.encrypted_header.length() == encrypted_header_size &&
    self.tag.length() == 32 else {
    raise @crypto.InvalidWireFormat("encrypted header or tag length")
  }
  validate_ciphertext(self.ciphertext.length())
  prefix(b'\x04') +
  self.encrypted_header +
  counter(self.ciphertext.length()) +
  self.ciphertext +
  self.tag
}

///|
pub fn HeaderMessage::decode(
  bytes : Bytes,
) -> HeaderMessage raise @crypto.SignalError {
  let reader = Reader::new(bytes)
  reader.prefix(b'\x04')
  let encrypted_header = reader.take(encrypted_header_size)
  let size = reader.counter()
  validate_ciphertext(size)
  let ciphertext = reader.take(size)
  let tag = reader.take(32)
  reader.finish()
  { encrypted_header, ciphertext, tag, }
}
