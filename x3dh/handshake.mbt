///|
#derive(Debug, Eq)
pub struct X3dhOutput {
  secret : Bytes
  associated_data : Bytes
}

///|
pub struct ResponderKeys {
  priv identity : @crypto.DhKeyPair
  priv signed_id : Int32
  priv signed_key : @crypto.DhKeyPair
  priv signature : Bytes
  priv one_time : Map[Int32, @crypto.DhKeyPair]
}

///|
pub fn ResponderKeys::new(
  identity : @crypto.DhKeyPair,
  signed_id : Int32,
  signed_key : @crypto.DhKeyPair,
  rng : &@crypto.CryptoRng,
) -> ResponderKeys raise @crypto.SignalError {
  guard signed_id >= 0 else { raise @crypto.InvalidPreKey }
  let signature = @crypto.xeddsa_sign(
    identity,
    @wire.encode_public(signed_key.public),
    rng,
  )
  { identity, signed_id, signed_key, signature, one_time: {}, }
}

///|
pub fn ResponderKeys::identity_public(self : ResponderKeys) -> Bytes {
  self.identity.public
}

///|
pub fn ResponderKeys::signed_key(self : ResponderKeys) -> @crypto.DhKeyPair {
  self.signed_key
}

///|
pub fn ResponderKeys::add_one_time(
  self : ResponderKeys,
  id : Int32,
  key : @crypto.DhKeyPair,
) -> Unit raise @crypto.SignalError {
  guard id >= 0 && !self.one_time.contains(id) else {
    raise @crypto.InvalidPreKey
  }
  self.one_time[id] = key
}

///|
fn ResponderKeys::lookup(
  self : ResponderKeys,
  id : Int32,
) -> @crypto.DhKeyPair raise @crypto.SignalError {
  guard self.one_time.get(id) is Some(key) else {
    raise @crypto.KeyNotFound(id)
  }
  key
}

///|
pub fn ResponderKeys::bundle(
  self : ResponderKeys,
  one_time_id : Int32?,
) -> @wire.PreKeyBundle raise @crypto.SignalError {
  let one_time = one_time_id.map(id => @wire.PublicPreKey::{
    id,
    key: self.lookup(id).public,
  })
  {
    identity: self.identity.public,
    signed: { id: self.signed_id, key: self.signed_key.public, },
    signature: self.signature,
    one_time,
  }
}

///|
fn finish(
  dh_material : Bytes,
  initiator : Bytes,
  responder : Bytes,
) -> X3dhOutput raise @crypto.SignalError {
  let secret = @crypto.hkdf_sha256(
    Bytes::make(32, b'\xff') + dh_material,
    Bytes::make(32, b'\x00'),
    b"MoonSignal_X3DH_v1",
    32,
  )
  {
    secret,
    associated_data: @wire.encode_public(initiator) +
    @wire.encode_public(responder),
  }
}

///|
/// Verify the recipient identity against the application's trusted identity first.
pub fn initiate(
  identity : @crypto.DhKeyPair,
  bundle : @wire.PreKeyBundle,
  rng : &@crypto.CryptoRng,
) -> (X3dhOutput, @wire.PreKeyMessage) raise @crypto.SignalError {
  let (material, message) = initiate_material(identity, bundle, rng)
  (finish(material, identity.public, bundle.identity), message)
}

///|
/// Supplies the ordered DH outputs to a higher-level handshake KDF.
pub fn initiate_material(
  identity : @crypto.DhKeyPair,
  bundle : @wire.PreKeyBundle,
  rng : &@crypto.CryptoRng,
) -> (Bytes, @wire.PreKeyMessage) raise @crypto.SignalError {
  guard bundle.signed.id >= 0 else { raise @crypto.InvalidPreKey }
  let signed = @wire.encode_public(bundle.signed.key)
  guard @crypto.xeddsa_verify(bundle.identity, signed, bundle.signature) else {
    raise @crypto.InvalidSignature
  }
  let ephemeral = @crypto.DhKeyPair::generate(rng)
  let dh = identity.agree(bundle.signed.key) +
    ephemeral.agree(bundle.identity) +
    ephemeral.agree(bundle.signed.key)
  let (material, one_time_id) = match bundle.one_time {
    None => (dh, None)
    Some(key) => {
      guard key.id >= 0 else { raise @crypto.InvalidPreKey }
      (dh + ephemeral.agree(key.key), Some(key.id))
    }
  }
  let message : @wire.PreKeyMessage = {
    identity: identity.public,
    ephemeral: ephemeral.public,
    signed_id: bundle.signed.id,
    one_time_id,
  }
  (material, message)
}

///|
/// Derive a candidate handshake. Consume the one-time key after accepting
/// the authenticated initial ciphertext.
pub fn ResponderKeys::respond(
  self : ResponderKeys,
  message : @wire.PreKeyMessage,
) -> X3dhOutput raise @crypto.SignalError {
  finish(self.respond_material(message), message.identity, self.identity.public)
}

///|
/// Supplies the ordered DH outputs to a higher-level handshake KDF.
pub fn ResponderKeys::respond_material(
  self : ResponderKeys,
  message : @wire.PreKeyMessage,
) -> Bytes raise @crypto.SignalError {
  guard message.signed_id == self.signed_id else { raise @crypto.InvalidPreKey }
  let dh = self.signed_key.agree(message.identity) +
    self.identity.agree(message.ephemeral) +
    self.signed_key.agree(message.ephemeral)
  match message.one_time_id {
    None => dh
    Some(id) => dh + self.lookup(id).agree(message.ephemeral)
  }
}

///|
pub fn ResponderKeys::consume_one_time(
  self : ResponderKeys,
  message : @wire.PreKeyMessage,
) -> Unit raise @crypto.SignalError {
  guard message.signed_id == self.signed_id else { raise @crypto.InvalidPreKey }
  if message.one_time_id is Some(id) {
    ignore(self.lookup(id))
    self.one_time.remove(id)
  }
}

///|
/// Sign an encoded ML-KEM-1024 prekey with the responder identity.
pub fn ResponderKeys::sign_kem_prekey(
  self : ResponderKeys,
  encoded : Bytes,
  rng : &@crypto.CryptoRng,
) -> Bytes raise @crypto.SignalError {
  guard encoded.length() == 1 + @crypto.mlkem1024_public_size &&
    encoded[0] == b'\x06' else {
    raise @crypto.InvalidPreKey
  }
  @crypto.xeddsa_sign(self.identity, encoded, rng)
}
