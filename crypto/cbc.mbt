///|
fn cbc_cipher(
  key : Bytes,
  iv : Bytes,
  data : Bytes,
) -> @aes.Cipher raise SignalError {
  require_length(key, 32)
  require_length(iv, 16)
  guard data.length() % 16 == 0 else { raise InvalidCiphertext }
  @aes.Cipher::new(key[:]) catch {
    _ => raise InvalidCiphertext
  }
}

///|
pub fn aes256_cbc_encrypt(
  key : Bytes,
  iv : Bytes,
  data : Bytes,
) -> Bytes raise SignalError {
  let cipher = cbc_cipher(key, iv, data)
  defer cipher.wipe()
  let output = Array(capacity=data.length())
  let mut previous = iv
  for offset = 0; offset < data.length(); offset = offset + 16 {
    let block = Bytes::makei(16, i => data[offset + i] ^ previous[i])
    let encrypted = cipher.encrypt(block[:])
    for byte in encrypted {
      output.push(byte)
    }
    previous = encrypted
  }
  Bytes::from_array(output[:])
}

///|
pub fn aes256_cbc_decrypt(
  key : Bytes,
  iv : Bytes,
  data : Bytes,
) -> Bytes raise SignalError {
  let cipher = cbc_cipher(key, iv, data)
  defer cipher.wipe()
  let output = Array(capacity=data.length())
  let mut previous = iv[:]
  for offset = 0; offset < data.length(); offset = offset + 16 {
    let block = data[offset:offset + 16]
    let decrypted = cipher.decrypt(block)
    for i in 0..<16 {
      output.push(decrypted[i] ^ previous[i])
    }
    previous = block
  }
  Bytes::from_array(output[:])
}
