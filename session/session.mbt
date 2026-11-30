///|
let initial_magic : Bytes = b"MSI\x01"

///|
let session_magic : Bytes = b"MSS\x01"

///|
#derive(Debug, Eq)
pub(all) struct InitialMessage {
  prekey : @wire.PreKeyMessage
  body : @wire.SignalMessage
}

///|
pub fn InitialMessage::encode(
  self : InitialMessage,
) -> Bytes raise @crypto.SignalError {
  let prekey = self.prekey.encode()
  initial_magic + @wire.counter(prekey.length()) + prekey + self.body.encode()
}

///|
pub fn InitialMessage::decode(
  data : Bytes,
) -> InitialMessage raise @crypto.SignalError {
  let reader = @wire.Reader::new(data)
  guard reader.take(4) == initial_magic else {
    raise @crypto.InvalidWireFormat("initial message version")
  }
  let length = reader.counter()
  guard length == 73 || length == 77 else {
    raise @crypto.InvalidWireFormat("initial prekey length")
  }
  let prekey = @wire.PreKeyMessage::decode(reader.take(length))
  let body = @wire.SignalMessage::decode(data[8 + length:].to_owned())
  { prekey, body, }
}

///|
pub struct Session {
  priv associated_data : Bytes
  priv ratchet : @ratchet.RatchetState
}

///|
pub fn Session::start(
  identity : @crypto.DhKeyPair,
  trusted_peer : Bytes,
  bundle : @wire.PreKeyBundle,
  plaintext : Bytes,
  rng : &@crypto.CryptoRng,
) -> (Session, InitialMessage) raise @crypto.SignalError {
  guard @crypto.ct_eq(bundle.identity, trusted_peer) else {
    raise @crypto.InvalidPublicKey
  }
  let (handshake, prekey) = @x3dh.initiate(identity, bundle, rng)
  let ratchet = @ratchet.RatchetState::init_alice(
    handshake.secret,
    bundle.signed.key,
    rng,
  )
  let body = ratchet.encrypt(
    plaintext,
    handshake.associated_data + prekey.encode(),
  )
  ({ associated_data: handshake.associated_data, ratchet, }, { prekey, body, })
}

///|
pub fn Session::accept(
  keys : @x3dh.ResponderKeys,
  trusted_peer : Bytes,
  initial : InitialMessage,
  rng : &@crypto.CryptoRng,
) -> (Session, Bytes) raise @crypto.SignalError {
  guard @crypto.ct_eq(initial.prekey.identity, trusted_peer) else {
    raise @crypto.InvalidPublicKey
  }
  guard initial.body.header.number == 0 && initial.body.header.previous == 0 else {
    raise @crypto.InvalidWireFormat("initial message counters")
  }
  let handshake = keys.respond(initial.prekey)
  let ratchet = @ratchet.RatchetState::init_bob(
    handshake.secret,
    keys.signed_key(),
  )
  let plaintext = ratchet.decrypt(
    initial.body,
    handshake.associated_data + initial.prekey.encode(),
    rng,
  )
  keys.consume_one_time(initial.prekey)
  ({ associated_data: handshake.associated_data, ratchet, }, plaintext)
}

///|
pub fn Session::encrypt(
  self : Session,
  plaintext : Bytes,
) -> @wire.SignalMessage raise @crypto.SignalError {
  self.ratchet.encrypt(plaintext, self.associated_data)
}

///|
pub fn Session::decrypt(
  self : Session,
  message : @wire.SignalMessage,
  rng : &@crypto.CryptoRng,
) -> Bytes raise @crypto.SignalError {
  self.ratchet.decrypt(message, self.associated_data, rng)
}

///|
/// Save in authenticated, rollback-safe storage because snapshots contain active keys.
pub fn Session::snapshot(self : Session) -> Bytes raise @crypto.SignalError {
  session_magic + self.associated_data + self.ratchet.snapshot()
}

///|
pub fn Session::restore(data : Bytes) -> Session raise @crypto.SignalError {
  let reader = @wire.Reader::new(data)
  guard reader.take(4) == session_magic else {
    raise @crypto.InvalidWireFormat("session snapshot version")
  }
  let associated_data = reader.take(66)
  guard associated_data[0] == b'\x05' && associated_data[33] == b'\x05' else {
    raise @crypto.InvalidWireFormat("session identity prefix")
  }
  {
    associated_data,
    ratchet: @ratchet.RatchetState::restore(data[70:].to_owned()),
  }
}
