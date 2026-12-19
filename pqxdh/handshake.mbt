///|
let bundle_version : Bytes = b"MPB\x01"

///|
let initial_version : Bytes = b"MPI\x01"

///|
#derive(Debug, Eq)
pub(all) struct Bundle {
  curve : @wire.PreKeyBundle
  key_id : Int32
  public_key : Bytes
  signature : Bytes
}

///|
#derive(Debug, Eq)
pub(all) struct Initial {
  prekey : @wire.PreKeyMessage
  key_id : Int32
  ciphertext : Bytes
}

///|
fn encode_kem(key : Bytes) -> Bytes raise @crypto.SignalError {
  let size = @crypto.mlkem1024_public_size
  guard key.length() == size else {
    raise @crypto.InvalidKeyLength(expected=size, actual=key.length())
  }
  b"\x06" + key
}

///|
pub fn Bundle::encode(self : Bundle) -> Bytes raise @crypto.SignalError {
  guard self.signature.length() == 64 else { raise @crypto.InvalidSignature }
  let curve = self.curve.encode()
  bundle_version +
  @wire.counter(curve.length()) +
  curve +
  @wire.counter(self.key_id) +
  encode_kem(self.public_key) +
  self.signature
}

///|
pub fn Bundle::decode(bytes : Bytes) -> Bundle raise @crypto.SignalError {
  let reader = @wire.Reader::new(bytes)
  guard reader.take(4) == bundle_version else {
    raise @crypto.InvalidWireFormat("PQXDH bundle version")
  }
  let length = reader.counter()
  guard length == 137 || length == 174 else {
    raise @crypto.InvalidWireFormat("PQXDH curve bundle length")
  }
  let curve = @wire.PreKeyBundle::decode(reader.take(length))
  let key_id = reader.counter()
  guard reader.byte() == b'\x06' else {
    raise @crypto.InvalidWireFormat("ML-KEM-1024 key prefix")
  }
  let public_key = reader.take(@crypto.mlkem1024_public_size)
  let signature = reader.take(64)
  reader.finish()
  { curve, key_id, public_key, signature, }
}

///|
pub fn Initial::encode(self : Initial) -> Bytes raise @crypto.SignalError {
  let size = @crypto.mlkem1024_ciphertext_size
  guard self.ciphertext.length() == size else {
    raise @crypto.InvalidKeyLength(
      expected=size,
      actual=self.ciphertext.length(),
    )
  }
  let prekey = self.prekey.encode()
  initial_version +
  @wire.counter(prekey.length()) +
  prekey +
  @wire.counter(self.key_id) +
  self.ciphertext
}

///|
pub fn Initial::decode(bytes : Bytes) -> Initial raise @crypto.SignalError {
  let reader = @wire.Reader::new(bytes)
  guard reader.take(4) == initial_version else {
    raise @crypto.InvalidWireFormat("PQXDH initial version")
  }
  let length = reader.counter()
  guard length == 73 || length == 77 else {
    raise @crypto.InvalidWireFormat("PQXDH initial curve length")
  }
  let prekey = @wire.PreKeyMessage::decode(reader.take(length))
  let key_id = reader.counter()
  let ciphertext = reader.take(@crypto.mlkem1024_ciphertext_size)
  reader.finish()
  { prekey, key_id, ciphertext, }
}

///|
priv struct SignedKem {
  key : @crypto.MlKem1024KeyPair
  signature : Bytes
}

///|
pub struct ResponderKeys {
  priv curve : @x3dh.ResponderKeys
  priv fallback_id : Int32
  priv fallback : SignedKem
  priv one_time : Map[Int32, SignedKem]
}

///|
fn new_kem(
  curve : @x3dh.ResponderKeys,
  rng : &@crypto.CryptoRng,
) -> SignedKem raise @crypto.SignalError {
  let key = @crypto.MlKem1024KeyPair::generate(rng)
  let signature = curve.sign_kem_prekey(encode_kem(key.public), rng)
  { key, signature, }
}

///|
pub fn ResponderKeys::new(
  curve : @x3dh.ResponderKeys,
  fallback_id : Int32,
  rng : &@crypto.CryptoRng,
) -> ResponderKeys raise @crypto.SignalError {
  guard fallback_id >= 0 else { raise @crypto.InvalidPreKey }
  { curve, fallback_id, fallback: new_kem(curve, rng), one_time: {}, }
}

///|
pub fn ResponderKeys::add_one_time(
  self : ResponderKeys,
  id : Int32,
  rng : &@crypto.CryptoRng,
) -> Unit raise @crypto.SignalError {
  guard id >= 0 && id != self.fallback_id && !self.one_time.contains(id) else {
    raise @crypto.InvalidPreKey
  }
  self.one_time[id] = new_kem(self.curve, rng)
}

///|
fn ResponderKeys::lookup(
  self : ResponderKeys,
  id : Int32,
) -> SignedKem raise @crypto.SignalError {
  if id == self.fallback_id {
    return self.fallback
  }
  guard self.one_time.get(id) is Some(key) else {
    raise @crypto.KeyNotFound(id)
  }
  key
}

///|
pub fn ResponderKeys::signed_curve_key(
  self : ResponderKeys,
) -> @crypto.DhKeyPair {
  self.curve.signed_key()
}

///|
pub fn ResponderKeys::bundle(
  self : ResponderKeys,
  curve_id : Int32?,
  kem_id : Int32?,
) -> Bundle raise @crypto.SignalError {
  let key_id = kem_id.unwrap_or(self.fallback_id)
  let kem = self.lookup(key_id)
  {
    curve: self.curve.bundle(curve_id),
    key_id,
    public_key: kem.key.public,
    signature: kem.signature,
  }
}

///|
#derive(Debug, Eq)
pub struct Handshake {
  secret : Bytes
  associated_data : Bytes
}

///|
fn finish_handshake(
  dh : Bytes,
  kem : Bytes,
  initiator : Bytes,
  responder : Bytes,
) -> Handshake raise @crypto.SignalError {
  let secret = @crypto.hkdf_sha512(
    Bytes::make(32, b'\xff') + dh + kem,
    Bytes::make(64, b'\x00'),
    b"MoonSignal_PQXDH_X25519_SHA512_MLKEM1024_v1",
    32,
  )
  {
    secret,
    associated_data: @wire.encode_public(initiator) +
    @wire.encode_public(responder),
  }
}

///|
/// Verify the peer identity against the application's trust store before initiating.
pub fn initiate(
  identity : @crypto.DhKeyPair,
  bundle : Bundle,
  rng : &@crypto.CryptoRng,
) -> (Handshake, Initial) raise @crypto.SignalError {
  guard bundle.key_id >= 0 else { raise @crypto.InvalidPreKey }
  guard @crypto.xeddsa_verify(
    bundle.curve.identity,
    encode_kem(bundle.public_key),
    bundle.signature,
  ) else {
    raise @crypto.InvalidSignature
  }
  let (dh, prekey) = @x3dh.initiate_material(identity, bundle.curve, rng)
  let (ciphertext, kem) = @crypto.mlkem1024_encapsulate(bundle.public_key, rng)
  (
    finish_handshake(dh, kem, identity.public, bundle.curve.identity),
    { prekey, key_id: bundle.key_id, ciphertext, },
  )
}

///|
/// Derive a candidate handshake. Authenticate the first ciphertext before consuming prekeys.
pub fn ResponderKeys::respond(
  self : ResponderKeys,
  initial : Initial,
) -> Handshake raise @crypto.SignalError {
  let kem = self.lookup(initial.key_id).key.decapsulate(initial.ciphertext)
  let dh = self.curve.respond_material(initial.prekey)
  finish_handshake(
    dh,
    kem,
    initial.prekey.identity,
    self.curve.identity_public(),
  )
}

///|
/// Commit prekey consumption after successful first-message authentication.
pub fn ResponderKeys::consume_one_time(
  self : ResponderKeys,
  initial : Initial,
) -> Unit raise @crypto.SignalError {
  ignore(self.lookup(initial.key_id))
  self.curve.consume_one_time(initial.prekey)
  if initial.key_id != self.fallback_id {
    self.one_time.remove(initial.key_id)
  }
}
