///|
pub struct Sender {
  priv group_id : Bytes
  priv mut epoch : Int32
  priv mut index : Int32
  priv mut chain : Bytes
  priv mut signing : @crypto.DhKeyPair
}

///|
pub fn Sender::new(
  group_id : Bytes,
  rng : &@crypto.CryptoRng,
) -> Sender raise @crypto.SignalError {
  guard group_id.length() == @wire.group_id_size else {
    raise @crypto.InvalidWireFormat("group ID length")
  }
  {
    group_id,
    epoch: 0,
    index: 0,
    chain: @crypto.random_bytes(rng, 32),
    signing: @crypto.DhKeyPair::generate(rng),
  }
}

///|
/// Distribute over an authenticated, confidential channel to each current member.
pub fn Sender::distribution(self : Sender) -> @wire.SenderKeyDistribution {
  {
    group_id: self.group_id,
    epoch: self.epoch,
    index: self.index,
    chain: self.chain,
    signing: self.signing.public,
  }
}

///|
/// Start a new epoch. The application sends the new distribution only to retained members.
pub fn Sender::rotate(
  self : Sender,
  rng : &@crypto.CryptoRng,
) -> Unit raise @crypto.SignalError {
  guard self.epoch < 2147483647 else {
    raise @crypto.InvalidWireFormat("group epoch exhausted")
  }
  let chain = @crypto.random_bytes(rng, 32)
  let signing = @crypto.DhKeyPair::generate(rng)
  self.epoch += 1
  self.index = 0
  self.chain = chain
  self.signing = signing
}

///|
fn group_ad(id : Bytes) -> Bytes {
  b"MoonSignal_SenderKeys_v1" + id
}

///|
pub fn Sender::encrypt(
  self : Sender,
  plaintext : Bytes,
  rng : &@crypto.CryptoRng,
) -> @wire.GroupMessage raise @crypto.SignalError {
  guard self.index < 2147483647 else {
    raise @crypto.InvalidWireFormat("group counter exhausted")
  }
  let (chain, message_key) = @ratchet.kdf_ck(self.chain)
  let body = @ratchet.encrypt_payload(
    message_key,
    plaintext,
    group_ad(self.group_id),
    { dh: self.signing.public, previous: self.epoch, number: self.index, },
  )
  let message : @wire.GroupMessage = {
    group_id: self.group_id,
    body,
    signature: b"",
  }
  let signature = @crypto.xeddsa_sign(
    self.signing,
    message.signing_input(),
    rng,
  )
  self.chain = chain
  self.index += 1
  { ..message, signature, }
}

///|
pub struct Receiver {
  priv group_id : Bytes
  priv mut epoch : Int32
  priv mut index : Int32
  priv mut chain : Bytes
  priv mut signing : Bytes
  priv mut skipped : Map[Int32, Bytes]
}

///|
/// Create one receiver per authenticated sender from that sender's distribution.
pub fn Receiver::new(
  expected_group : Bytes,
  distribution : @wire.SenderKeyDistribution,
) -> Receiver raise @crypto.SignalError {
  ignore(distribution.encode())
  guard @crypto.ct_eq(expected_group, distribution.group_id) else {
    raise @crypto.InvalidPreKey
  }
  {
    group_id: expected_group,
    epoch: distribution.epoch,
    index: distribution.index,
    chain: distribution.chain,
    signing: distribution.signing,
    skipped: {},
  }
}

///|
/// Install a newer authenticated distribution from the same sender.
pub fn Receiver::install(
  self : Receiver,
  distribution : @wire.SenderKeyDistribution,
) -> Unit raise @crypto.SignalError {
  guard distribution.epoch > self.epoch else { raise @crypto.InvalidPreKey }
  let updated = Receiver::new(self.group_id, distribution)
  self.epoch = updated.epoch
  self.index = updated.index
  self.chain = updated.chain
  self.signing = updated.signing
  self.skipped = updated.skipped
}

///|
pub fn Receiver::skipped_key_count(self : Receiver) -> Int32 {
  self.skipped.length()
}

///|
pub fn Receiver::decrypt(
  self : Receiver,
  message : @wire.GroupMessage,
) -> Bytes raise @crypto.SignalError {
  let header = message.body.header
  guard message.group_id == self.group_id &&
    header.previous == self.epoch &&
    header.dh == self.signing else {
    raise @crypto.InvalidPreKey
  }
  guard header.number >= 0 && header.number < 2147483647 else {
    raise @crypto.InvalidWireFormat("group counter out of range")
  }
  guard @crypto.xeddsa_verify(
    self.signing,
    message.signing_input(),
    message.signature,
  ) else {
    raise @crypto.InvalidSignature
  }
  let ad = group_ad(self.group_id)
  let skipped = self.skipped
  if skipped.get(header.number) is Some(key) {
    let plaintext = @ratchet.decrypt_payload(key, message.body, ad)
    skipped.remove(header.number)
    return plaintext
  }
  let gap = header.number - self.index
  guard gap >= 0 else { raise @crypto.DuplicateMessage(header.number) }
  guard gap <= @ratchet.max_skip else {
    raise @crypto.MaxSkipExceeded(requested=gap, limit=@ratchet.max_skip)
  }
  let total = skipped.length() + gap
  guard total <= @ratchet.max_stored_skipped_keys else {
    raise @crypto.MaxSkipExceeded(
      requested=total,
      limit=@ratchet.max_stored_skipped_keys,
    )
  }
  let pending = Array(capacity=gap)
  let mut chain = self.chain
  for _ in 0..<gap {
    let (next, key) = @ratchet.kdf_ck(chain)
    pending.push(key)
    chain = next
  }
  let (next, key) = @ratchet.kdf_ck(chain)
  let plaintext = @ratchet.decrypt_payload(key, message.body, ad)
  for i in 0..<pending.length() {
    skipped[self.index + i] = pending[i]
  }
  self.chain = next
  self.index = header.number + 1
  plaintext
}
