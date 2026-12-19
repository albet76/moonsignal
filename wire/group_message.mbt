///|
pub let group_id_size : Int32 = 16

///|
#derive(Debug, Eq)
pub(all) struct SenderKeyDistribution {
  group_id : Bytes
  epoch : Int32
  index : Int32
  chain : Bytes
  signing : Bytes
}

///|
pub fn SenderKeyDistribution::encode(
  self : SenderKeyDistribution,
) -> Bytes raise @crypto.SignalError {
  guard self.group_id.length() == group_id_size &&
    self.chain.length() == 32 &&
    self.index < 2147483647 else {
    raise @crypto.InvalidPreKey
  }
  prefix(b'\x05') +
  self.group_id +
  counter(self.epoch) +
  counter(self.index) +
  self.chain +
  encode_public(self.signing)
}

///|
pub fn SenderKeyDistribution::decode(
  bytes : Bytes,
) -> SenderKeyDistribution raise @crypto.SignalError {
  let reader = Reader::new(bytes)
  reader.prefix(b'\x05')
  let group_id = reader.take(group_id_size)
  let epoch = reader.counter()
  let index = reader.counter()
  guard index < 2147483647 else { raise @crypto.InvalidPreKey }
  let chain = reader.take(32)
  let signing = read_public(reader)
  reader.finish()
  { group_id, epoch, index, chain, signing, }
}

///|
#derive(Debug, Eq)
pub(all) struct GroupMessage {
  group_id : Bytes
  body : SignalMessage
  signature : Bytes
}

///|
pub fn GroupMessage::signing_input(
  self : GroupMessage,
) -> Bytes raise @crypto.SignalError {
  guard self.group_id.length() == group_id_size else {
    raise @crypto.InvalidWireFormat("group ID length")
  }
  prefix(b'\x06') + self.group_id + self.body.encode()
}

///|
pub fn GroupMessage::encode(
  self : GroupMessage,
) -> Bytes raise @crypto.SignalError {
  guard self.signature.length() == 64 else { raise @crypto.InvalidSignature }
  self.signing_input() + self.signature
}

///|
pub fn GroupMessage::decode(
  bytes : Bytes,
) -> GroupMessage raise @crypto.SignalError {
  let reader = Reader::new(bytes)
  reader.prefix(b'\x06')
  let group_id = reader.take(group_id_size)
  let length = bytes.length() - 2 - group_id_size - 64
  guard length <= 43 + 4 + max_ciphertext + 32 else {
    raise @crypto.InvalidCiphertext
  }
  let body = SignalMessage::decode(reader.take(length))
  let signature = reader.take(64)
  reader.finish()
  { group_id, body, signature, }
}
