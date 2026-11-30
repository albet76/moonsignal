///|
fn check_key(key : Bytes) -> Unit raise @crypto.SignalError {
  guard key.length() == 32 else {
    raise @crypto.InvalidKeyLength(expected=32, actual=key.length())
  }
}

///|
pub fn kdf_rk(
  root : Bytes,
  dh : Bytes,
) -> (Bytes, Bytes) raise @crypto.SignalError {
  check_key(root)
  check_key(dh)
  let keys = @crypto.hkdf_sha256(
    dh, root, b"MoonSignal_DoubleRatchet_Root_v1", 64,
  )
  (keys[:32].to_owned(), keys[32:].to_owned())
}

///|
pub fn kdf_ck(chain : Bytes) -> (Bytes, Bytes) raise @crypto.SignalError {
  check_key(chain)
  (@crypto.hmac_sha256(chain, b"\x02"), @crypto.hmac_sha256(chain, b"\x01"))
}

///|
fn message_keys(key : Bytes) -> (Bytes, Bytes, Bytes) raise @crypto.SignalError {
  check_key(key)
  let keys = @crypto.hkdf_sha256(
    key,
    Bytes::make(32, b'\x00'),
    b"MoonSignal_DoubleRatchet_Message_v1",
    80,
  )
  (keys[:32].to_owned(), keys[32:64].to_owned(), keys[64:].to_owned())
}

///|
fn authentication_input(
  header : @wire.SignalHeader,
  ad : Bytes,
  ciphertext : Bytes,
) -> Bytes raise @crypto.SignalError {
  @wire.counter(ad.length()) +
  ad +
  header.encode() +
  @wire.counter(ciphertext.length()) +
  ciphertext
}

///|
pub fn encrypt_payload(
  key : Bytes,
  plaintext : Bytes,
  ad : Bytes,
  header : @wire.SignalHeader,
) -> @wire.SignalMessage raise @crypto.SignalError {
  guard plaintext.length() < @wire.max_ciphertext else {
    raise @crypto.InvalidCiphertext
  }
  let (enc, mac, iv) = message_keys(key)
  let padding = 16 - plaintext.length() % 16
  let ciphertext = @crypto.aes256_cbc_encrypt(
    enc,
    iv,
    plaintext + Bytes::make(padding, padding.to_byte()),
  )
  let tag = @crypto.hmac_sha256(
    mac,
    authentication_input(header, ad, ciphertext),
  )
  { header, ciphertext, tag, }
}

///|
pub fn decrypt_payload(
  key : Bytes,
  message : @wire.SignalMessage,
  ad : Bytes,
) -> Bytes raise @crypto.SignalError {
  let length = message.ciphertext.length()
  guard length > 0 && length <= @wire.max_ciphertext && length % 16 == 0 else {
    raise @crypto.InvalidCiphertext
  }
  let (enc, mac, iv) = message_keys(key)
  let tag = @crypto.hmac_sha256(
    mac,
    authentication_input(message.header, ad, message.ciphertext),
  )
  guard @crypto.ct_eq(tag, message.tag) else { raise @crypto.InvalidMac }
  let padded = @crypto.aes256_cbc_decrypt(enc, iv, message.ciphertext)
  let padding = padded[length - 1].to_int()
  guard padding >= 1 && padding <= 16 else { raise @crypto.InvalidPadding }
  let tail = padded[length - padding:].to_owned()
  guard @crypto.ct_eq(tail, Bytes::make(padding, padding.to_byte())) else {
    raise @crypto.InvalidPadding
  }
  padded[:length - padding].to_owned()
}
