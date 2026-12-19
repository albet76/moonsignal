///|
let pq_initial_version : Bytes = b"MSP\x01"

///|
#derive(Debug, Eq)
pub(all) struct PqInitialMessage {
  prekey : @pqxdh.Initial
  body : @wire.SignalMessage
}

///|
pub fn PqInitialMessage::encode(
  self : PqInitialMessage,
) -> Bytes raise @crypto.SignalError {
  let prekey = self.prekey.encode()
  pq_initial_version +
  @wire.counter(prekey.length()) +
  prekey +
  self.body.encode()
}

///|
pub fn PqInitialMessage::decode(
  bytes : Bytes,
) -> PqInitialMessage raise @crypto.SignalError {
  let reader = @wire.Reader::new(bytes)
  guard reader.take(4) == pq_initial_version else {
    raise @crypto.InvalidWireFormat("PQXDH session initial version")
  }
  let length = reader.counter()
  let base = 12 + @crypto.mlkem1024_ciphertext_size
  guard length == base + 73 || length == base + 77 else {
    raise @crypto.InvalidWireFormat("PQXDH session initial length")
  }
  let prekey = @pqxdh.Initial::decode(reader.take(length))
  let body = @wire.SignalMessage::decode(bytes[8 + length:].to_owned())
  { prekey, body, }
}

///|
pub fn Session::start_pq(
  identity : @crypto.DhKeyPair,
  trusted_peer : Bytes,
  bundle : @pqxdh.Bundle,
  plaintext : Bytes,
  rng : &@crypto.CryptoRng,
) -> (Session, PqInitialMessage) raise @crypto.SignalError {
  guard @crypto.ct_eq(bundle.curve.identity, trusted_peer) else {
    raise @crypto.InvalidPublicKey
  }
  let (handshake, prekey) = @pqxdh.initiate(identity, bundle, rng)
  let ratchet = @ratchet.RatchetState::init_alice(
    handshake.secret,
    bundle.curve.signed.key,
    rng,
  )
  let body = ratchet.encrypt(
    plaintext,
    handshake.associated_data + prekey.encode(),
  )
  ({ associated_data: handshake.associated_data, ratchet, }, { prekey, body, })
}

///|
pub fn Session::accept_pq(
  keys : @pqxdh.ResponderKeys,
  trusted_peer : Bytes,
  initial : PqInitialMessage,
  rng : &@crypto.CryptoRng,
) -> (Session, Bytes) raise @crypto.SignalError {
  guard @crypto.ct_eq(initial.prekey.prekey.identity, trusted_peer) else {
    raise @crypto.InvalidPublicKey
  }
  guard initial.body.header.number == 0 && initial.body.header.previous == 0 else {
    raise @crypto.InvalidWireFormat("PQXDH initial message counters")
  }
  let handshake = keys.respond(initial.prekey)
  let ratchet = @ratchet.RatchetState::init_bob(
    handshake.secret,
    keys.signed_curve_key(),
  )
  let plaintext = ratchet.decrypt(
    initial.body,
    handshake.associated_data + initial.prekey.encode(),
    rng,
  )
  keys.consume_one_time(initial.prekey)
  ({ associated_data: handshake.associated_data, ratchet, }, plaintext)
}
