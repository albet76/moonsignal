///|
priv struct Chain {
  key : Bytes
  index : Int32
}

///|
priv struct CoreState {
  root : Bytes
  own_key : @crypto.DhKeyPair
  remote : Bytes?
  sending : Chain?
  receiving : Chain?
  previous : Int32
}

///|
pub struct RatchetState {
  priv mut core : CoreState
  priv skipped : Map[SkippedKeyId, Bytes]
}

///|
pub fn RatchetState::init_alice(
  secret : Bytes,
  recipient_key : Bytes,
  rng : &@crypto.CryptoRng,
) -> RatchetState raise @crypto.SignalError {
  check_key(secret)
  let own_key = @crypto.DhKeyPair::generate(rng)
  let (root, key) = kdf_rk(secret, own_key.agree(recipient_key))
  {
    core: {
      root,
      own_key,
      remote: Some(recipient_key),
      sending: Some({ key, index: 0, }),
      receiving: None,
      previous: 0,
    },
    skipped: {},
  }
}

///|
pub fn RatchetState::init_bob(
  secret : Bytes,
  key : @crypto.DhKeyPair,
) -> RatchetState raise @crypto.SignalError {
  check_key(secret)
  {
    core: {
      root: secret,
      own_key: key,
      remote: None,
      sending: None,
      receiving: None,
      previous: 0,
    },
    skipped: {},
  }
}

///|
fn Chain::advance(self : Chain) -> (Chain, Bytes) raise @crypto.SignalError {
  guard self.index < 2147483647 else {
    raise @crypto.InvalidWireFormat("chain counter exhausted")
  }
  let (key, message_key) = kdf_ck(self.key)
  ({ key, index: self.index + 1, }, message_key)
}

///|
pub fn RatchetState::encrypt(
  self : RatchetState,
  plaintext : Bytes,
  ad : Bytes,
) -> @wire.SignalMessage raise @crypto.SignalError {
  let core = self.core
  guard core.sending is Some(chain) else { raise @crypto.MissingChain }
  let header : @wire.SignalHeader = {
    dh: core.own_key.public,
    previous: core.previous,
    number: chain.index,
  }
  let (next, message_key) = chain.advance()
  let encrypted = encrypt_payload(message_key, plaintext, ad, header)
  self.core = { ..core, sending: Some(next), }
  encrypted
}

///|
pub fn RatchetState::decrypt(
  self : RatchetState,
  message : @wire.SignalMessage,
  ad : Bytes,
  rng : &@crypto.CryptoRng,
) -> Bytes raise @crypto.SignalError {
  let core = self.core
  let header = message.header
  guard header.number >= 0 && header.number < 2147483647 && header.previous >= 0 else {
    raise @crypto.InvalidWireFormat("invalid ratchet counter")
  }
  let id = (header.dh, header.number)
  if self.skipped.get(id) is Some(key) {
    let plaintext = decrypt_payload(key, message, ad)
    self.skipped.remove(id)
    return plaintext
  }
  let pending = []
  let already_stored = self.skipped.length()
  let step_dh = core.remote != Some(header.dh)
  let (root, chain) = if step_dh {
    if (core.remote, core.receiving) is (Some(old_dh), Some(old_chain)) {
      ignore(
        old_chain.skip_until(old_dh, header.previous, pending, already_stored),
      )
    } else {
      guard header.previous == 0 else {
        raise @crypto.InvalidWireFormat("missing previous receiving chain")
      }
    }
    let (root, key) = kdf_rk(core.root, core.own_key.agree(header.dh))
    (root, { key, index: 0, })
  } else {
    guard core.receiving is Some(chain) else { raise @crypto.MissingChain }
    (core.root, chain)
  }
  let ready = chain.skip_until(
    header.dh,
    header.number,
    pending,
    already_stored,
  )
  let (next, message_key) = ready.advance()
  let plaintext = decrypt_payload(message_key, message, ad)
  let updated = { ..core, receiving: Some(next), }
  self.core = if step_dh {
    let own_key = @crypto.DhKeyPair::generate(rng)
    let (root, key) = kdf_rk(root, own_key.agree(header.dh))
    {
      ..updated,
      root,
      own_key,
      remote: Some(header.dh),
      sending: Some({ key, index: 0, }),
      previous: core.sending.map(chain => chain.index).unwrap_or(0),
    }
  } else {
    updated
  }
  for pair in pending {
    let (id, key) = pair
    self.skipped[id] = key
  }
  plaintext
}
