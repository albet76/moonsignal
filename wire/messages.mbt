///|
pub let max_ciphertext : Int32 = 16 * 1024 * 1024

///|
#derive(Debug, Eq)
pub(all) struct SignalHeader {
  dh : Bytes
  previous : Int32
  number : Int32
}

///|
pub fn SignalHeader::encode(
  self : SignalHeader,
) -> Bytes raise @crypto.SignalError {
  prefix(b'\x01') +
  encode_public(self.dh) +
  counter(self.previous) +
  counter(self.number)
}

///|
#derive(Debug, Eq)
pub(all) struct SignalMessage {
  header : SignalHeader
  ciphertext : Bytes
  tag : Bytes
}

///|
pub fn SignalMessage::encode(
  self : SignalMessage,
) -> Bytes raise @crypto.SignalError {
  validate_ciphertext(self.ciphertext.length())
  guard self.tag.length() == 32 else {
    raise @crypto.InvalidWireFormat("tag length")
  }
  self.header.encode() +
  counter(self.ciphertext.length()) +
  self.ciphertext +
  self.tag
}

///|
fn validate_ciphertext(length : Int32) -> Unit raise @crypto.SignalError {
  guard length > 0 && length <= max_ciphertext && length % 16 == 0 else {
    raise @crypto.InvalidCiphertext
  }
}

///|
pub fn SignalMessage::decode(
  data : Bytes,
) -> SignalMessage raise @crypto.SignalError {
  let reader = Reader::new(data)
  reader.prefix(b'\x01')
  let dh = read_public(reader)
  let previous = reader.counter()
  let number = reader.counter()
  let length = reader.counter()
  validate_ciphertext(length)
  let ciphertext = reader.take(length)
  let tag = reader.take(32)
  reader.finish()
  { header: { dh, previous, number, }, ciphertext, tag, }
}

///|
#derive(Debug, Eq)
pub(all) struct PublicPreKey {
  id : Int32
  key : Bytes
}

///|
#derive(Debug, Eq)
pub(all) struct PreKeyBundle {
  identity : Bytes
  signed : PublicPreKey
  signature : Bytes
  one_time : PublicPreKey?
}

///|
pub fn PreKeyBundle::encode(
  self : PreKeyBundle,
) -> Bytes raise @crypto.SignalError {
  guard self.signature.length() == 64 else { raise @crypto.InvalidSignature }
  let one_time = match self.one_time {
    None => b"\x00"
    Some(key) => b"\x01" + counter(key.id) + encode_public(key.key)
  }
  prefix(b'\x02') +
  encode_public(self.identity) +
  counter(self.signed.id) +
  encode_public(self.signed.key) +
  self.signature +
  one_time
}

///|
pub fn PreKeyBundle::decode(
  data : Bytes,
) -> PreKeyBundle raise @crypto.SignalError {
  let reader = Reader::new(data)
  reader.prefix(b'\x02')
  let identity = read_public(reader)
  let signed = { id: reader.counter(), key: read_public(reader), }
  let signature = reader.take(64)
  let one_time = match reader.byte() {
    b'\x00' => None
    b'\x01' => Some({ id: reader.counter(), key: read_public(reader), })
    _ => raise @crypto.InvalidWireFormat("invalid optional prekey flag")
  }
  reader.finish()
  { identity, signed, signature, one_time, }
}

///|
#derive(Debug, Eq)
pub(all) struct PreKeyMessage {
  identity : Bytes
  ephemeral : Bytes
  signed_id : Int32
  one_time_id : Int32?
}

///|
pub fn PreKeyMessage::encode(
  self : PreKeyMessage,
) -> Bytes raise @crypto.SignalError {
  let one_time = match self.one_time_id {
    None => b"\x00"
    Some(id) => b"\x01" + counter(id)
  }
  prefix(b'\x03') +
  encode_public(self.identity) +
  encode_public(self.ephemeral) +
  counter(self.signed_id) +
  one_time
}

///|
pub fn PreKeyMessage::decode(
  data : Bytes,
) -> PreKeyMessage raise @crypto.SignalError {
  let reader = Reader::new(data)
  reader.prefix(b'\x03')
  let identity = read_public(reader)
  let ephemeral = read_public(reader)
  let signed_id = reader.counter()
  let one_time_id = match reader.byte() {
    b'\x00' => None
    b'\x01' => Some(reader.counter())
    _ => raise @crypto.InvalidWireFormat("invalid optional prekey flag")
  }
  reader.finish()
  { identity, ephemeral, signed_id, one_time_id, }
}
