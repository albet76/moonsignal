///|
let header_snapshot_version : Bytes = b"MRH\x01"

///|
let header_padding : Bytes = b"\x05\x05\x05\x05\x05"

///|
pub struct HeaderRatchet {
  priv state : RatchetState
  priv mut sending_header : Bytes?
  priv mut receiving_header : Bytes?
  priv mut next_sending_header : Bytes
  priv mut next_receiving_header : Bytes
}

///|
fn header_kdf(
  root : Bytes,
  dh : Bytes,
) -> (Bytes, Bytes, Bytes) raise @crypto.SignalError {
  let keys = @crypto.hkdf_sha256(
    dh, root, b"MoonSignal_HeaderRatchet_Root_v1", 96,
  )
  (keys[:32].to_owned(), keys[32:64].to_owned(), keys[64:].to_owned())
}

///|
fn initial_headers(secret : Bytes) -> (Bytes, Bytes) raise @crypto.SignalError {
  check_key(secret)
  let keys = @crypto.hkdf_sha256(
    secret,
    Bytes::make(32, b'\x00'),
    b"MoonSignal_HeaderRatchet_Init_v1",
    64,
  )
  (keys[:32].to_owned(), keys[32:].to_owned())
}

///|
pub fn HeaderRatchet::init_alice(
  secret : Bytes,
  recipient : Bytes,
  rng : &@crypto.CryptoRng,
) -> HeaderRatchet raise @crypto.SignalError {
  let (first, second) = initial_headers(secret)
  let own_key = @crypto.DhKeyPair::generate(rng)
  let (root, chain, next) = header_kdf(secret, own_key.agree(recipient))
  let state : RatchetState = {
    core: {
      root,
      own_key,
      remote: Some(recipient),
      sending: Some({ key: chain, index: 0, }),
      receiving: None,
      previous: 0,
    },
    skipped: {},
  }
  {
    state,
    sending_header: Some(first),
    receiving_header: None,
    next_sending_header: next,
    next_receiving_header: second,
  }
}

///|
pub fn HeaderRatchet::init_bob(
  secret : Bytes,
  key : @crypto.DhKeyPair,
) -> HeaderRatchet raise @crypto.SignalError {
  let (first, second) = initial_headers(secret)
  {
    state: RatchetState::init_bob(secret, key),
    sending_header: None,
    receiving_header: None,
    next_sending_header: second,
    next_receiving_header: first,
  }
}

///|
fn header_cipher_keys(key : Bytes) -> (Bytes, Bytes) raise @crypto.SignalError {
  let keys = @crypto.hkdf_sha256(
    key,
    Bytes::make(32, b'\x00'),
    b"MoonSignal_HeaderRatchet_AE_v1",
    64,
  )
  (keys[:32].to_owned(), keys[32:].to_owned())
}

///|
fn encrypt_header(
  key : Bytes,
  header : @wire.SignalHeader,
  rng : &@crypto.CryptoRng,
) -> Bytes raise @crypto.SignalError {
  let (encryption, authentication) = header_cipher_keys(key)
  let iv = @crypto.random_bytes(rng, 16)
  let ciphertext = @crypto.aes256_cbc_encrypt(
    encryption,
    iv,
    header.encode() + header_padding,
  )
  let envelope = iv + ciphertext
  envelope + @crypto.hmac_sha256(authentication, envelope)
}

///|
fn open_header(
  key : Bytes,
  envelope : Bytes,
) -> @wire.SignalHeader? raise @crypto.SignalError {
  let (encryption, authentication) = header_cipher_keys(key)
  let tag = @crypto.hmac_sha256(authentication, envelope[:64].to_owned())
  if !@crypto.ct_eq(tag, envelope[64:].to_owned()) {
    return None
  }
  let decoded = @crypto.aes256_cbc_decrypt(
    encryption,
    envelope[:16].to_owned(),
    envelope[16:64].to_owned(),
  )
  guard @crypto.ct_eq(decoded[43:].to_owned(), header_padding) else {
    raise @crypto.InvalidPadding
  }
  Some(@wire.SignalHeader::decode(decoded[:43].to_owned()))
}

///|
pub fn HeaderRatchet::encrypt(
  self : HeaderRatchet,
  plaintext : Bytes,
  ad : Bytes,
  rng : &@crypto.CryptoRng,
) -> @wire.HeaderMessage raise @crypto.SignalError {
  let core = self.state.core
  guard (core.sending, self.sending_header) is (Some(chain), Some(key)) else {
    raise @crypto.MissingChain
  }
  let header : @wire.SignalHeader = {
    dh: core.own_key.public,
    previous: core.previous,
    number: chain.index,
  }
  let envelope = encrypt_header(key, header, rng)
  let (next, message_key) = chain.advance()
  let body = encrypt_payload(message_key, plaintext, ad + envelope, header)
  self.state.core = { ..core, sending: Some(next), }
  { encrypted_header: envelope, ciphertext: body.ciphertext, tag: body.tag, }
}

///|
priv enum HeaderChain {
  Current
  Next
  Skipped
}

///|
fn HeaderRatchet::locate_header(
  self : HeaderRatchet,
  envelope : Bytes,
) -> (@wire.SignalHeader, Bytes, HeaderChain) raise @crypto.SignalError {
  guard envelope.length() == @wire.encrypted_header_size else {
    raise @crypto.InvalidWireFormat("encrypted header length")
  }
  if self.receiving_header is Some(key) &&
    open_header(key, envelope) is Some(header) {
    return (header, key, Current)
  }
  let next = self.next_receiving_header
  if open_header(next, envelope) is Some(header) {
    return (header, next, Next)
  }
  let tried : Map[Bytes, Bool] = Map([])
  for entry in self.state.skipped.iter() {
    let ((key, _), _) = entry
    if self.receiving_header != Some(key) && key != next && !tried.contains(key) {
      if open_header(key, envelope) is Some(header) {
        return (header, key, Skipped)
      }
      tried[key] = true
    }
  }
  raise @crypto.InvalidMac
}

///|
pub fn HeaderRatchet::decrypt(
  self : HeaderRatchet,
  message : @wire.HeaderMessage,
  ad : Bytes,
  rng : &@crypto.CryptoRng,
) -> Bytes raise @crypto.SignalError {
  let (header, header_key, kind) = self.locate_header(message.encrypted_header)
  guard header.number < 2147483647 else {
    raise @crypto.InvalidWireFormat("encrypted ratchet counter exhausted")
  }
  let wire : @wire.SignalMessage = {
    header,
    ciphertext: message.ciphertext,
    tag: message.tag,
  }
  let bound_ad = ad + message.encrypted_header
  let skipped = self.state.skipped
  let id = (header_key, header.number)
  if skipped.get(id) is Some(key) {
    let plaintext = decrypt_payload(key, wire, bound_ad)
    skipped.remove(id)
    return plaintext
  }
  guard !(kind is Skipped) else {
    raise @crypto.DuplicateMessage(header.number)
  }
  let core = self.state.core
  let pending = []
  let (root, chain, next_receiving_header) = match kind {
    Next => {
      if (core.receiving, self.receiving_header)
        is (Some(old), Some(old_header)) {
        ignore(
          old.skip_until(old_header, header.previous, pending, skipped.length()),
        )
      } else {
        guard header.previous == 0 else {
          raise @crypto.InvalidWireFormat("missing previous receiving chain")
        }
      }
      let (root, key, next) = header_kdf(
        core.root,
        core.own_key.agree(header.dh),
      )
      (root, { key, index: 0, }, next)
    }
    Current | Skipped => {
      guard core.remote == Some(header.dh) && core.receiving is Some(chain) else {
        raise @crypto.InvalidWireFormat("encrypted header chain mismatch")
      }
      (core.root, chain, self.next_receiving_header)
    }
  }
  let ready = chain.skip_until(
    header_key,
    header.number,
    pending,
    skipped.length(),
  )
  let (receiving, message_key) = ready.advance()
  let plaintext = decrypt_payload(message_key, wire, bound_ad)
  if kind is Next {
    let own_key = @crypto.DhKeyPair::generate(rng)
    let (root, sending, next_sending) = header_kdf(
      root,
      own_key.agree(header.dh),
    )
    self.state.core = {
      root,
      own_key,
      remote: Some(header.dh),
      sending: Some({ key: sending, index: 0, }),
      receiving: Some(receiving),
      previous: core.sending.map(x => x.index).unwrap_or(0),
    }
    self.receiving_header = Some(header_key)
    self.next_receiving_header = next_receiving_header
    self.sending_header = Some(self.next_sending_header)
    self.next_sending_header = next_sending
  } else {
    self.state.core = { ..core, receiving: Some(receiving), }
  }
  for entry in pending {
    let (id, key) = entry
    skipped[id] = key
  }
  plaintext
}

///|
pub fn HeaderRatchet::skipped_key_count(self : HeaderRatchet) -> Int32 {
  self.state.skipped_key_count()
}

///|
fn encode_header_slot(key : Bytes?) -> Bytes {
  match key {
    None => b"\x00"
    Some(bytes) => b"\x01" + bytes
  }
}

///|
fn read_header_slot(reader : @wire.Reader) -> Bytes? raise @crypto.SignalError {
  match reader.byte() {
    b'\x00' => None
    b'\x01' => Some(reader.take(32))
    _ => raise @crypto.InvalidWireFormat("header key slot")
  }
}

///|
/// Save in authenticated, rollback-safe storage. The snapshot contains private keys.
pub fn HeaderRatchet::snapshot(
  self : HeaderRatchet,
) -> Bytes raise @crypto.SignalError {
  let state = self.state.snapshot()
  header_snapshot_version +
  encode_header_slot(self.sending_header) +
  encode_header_slot(self.receiving_header) +
  self.next_sending_header +
  self.next_receiving_header +
  @wire.counter(state.length()) +
  state
}

///|
pub fn HeaderRatchet::restore(
  bytes : Bytes,
) -> HeaderRatchet raise @crypto.SignalError {
  let reader = @wire.Reader::new(bytes)
  guard reader.take(4) == header_snapshot_version else {
    raise @crypto.InvalidWireFormat("encrypted ratchet snapshot version")
  }
  let sending_header = read_header_slot(reader)
  let receiving_header = read_header_slot(reader)
  let next_sending_header = reader.take(32)
  let next_receiving_header = reader.take(32)
  let length = reader.counter()
  guard length <= 200 + max_stored_skipped_keys * 68 else {
    raise @crypto.InvalidWireFormat("encrypted ratchet snapshot length")
  }
  let state = RatchetState::restore(reader.take(length))
  reader.finish()
  guard (state.core.sending is Some(_)) == (sending_header is Some(_)) &&
    (state.core.receiving is Some(_)) == (receiving_header is Some(_)) else {
    raise @crypto.InvalidWireFormat("inconsistent header key slots")
  }
  for entry in state.skipped.iter() {
    let ((key, index), _) = entry
    if receiving_header == Some(key) && state.core.receiving is Some(chain) {
      guard index < chain.index else {
        raise @crypto.InvalidWireFormat("future encrypted skipped key")
      }
    }
  }
  {
    state,
    sending_header,
    receiving_header,
    next_sending_header,
    next_receiving_header,
  }
}
