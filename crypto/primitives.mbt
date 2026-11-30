///|
#derive(Debug, Eq)
pub(all) suberror SignalError {
  InvalidKeyLength(expected~ : Int32, actual~ : Int32)
  InvalidPublicKey
  InvalidSignature
  InvalidMac
  InvalidPadding
  InvalidCiphertext
  InvalidWireFormat(String)
  DuplicateMessage(Int32)
  MaxSkipExceeded(requested~ : Int32, limit~ : Int32)
  MissingChain
  InvalidPreKey
  KeyNotFound(Int32)
  SessionNotFound(String)
  UnsupportedVersion(Byte)
}

///|
/// Implementations must fill the entire buffer with independent CSPRNG bytes.
pub(open) trait CryptoRng {
  fn fill_bytes(Self, FixedArray[Byte]) -> Unit raise SignalError
}

///|
pub fn random_bytes(
  rng : &CryptoRng,
  length : Int32,
) -> Bytes raise SignalError {
  guard length >= 0 else { raise InvalidKeyLength(expected=0, actual=length) }
  let buffer = FixedArray::make(length, b'\x00')
  defer zeroize(buffer)
  rng.fill_bytes(buffer)
  Bytes::makei(length, i => buffer[i])
}

///|
pub fn zeroize(buffer : FixedArray[Byte]) -> Unit {
  for i in 0..<buffer.length() {
    buffer[i] = b'\x00'
  }
}

///|
/// Compare fixed-length values without exiting early on byte differences.
pub fn ct_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut difference = 0
  for i in 0..<a.length() {
    difference = difference | (a[i].to_int() ^ b[i].to_int())
  }
  difference == 0
}

///|
fn require_length(value : Bytes, length : Int32) -> Unit raise SignalError {
  guard value.length() == length else {
    raise InvalidKeyLength(expected=length, actual=value.length())
  }
}

///|
pub struct DhKeyPair {
  priv secret : Bytes
  public : Bytes
}

///|
pub fn DhKeyPair::from_secret(secret : Bytes) -> DhKeyPair raise SignalError {
  require_length(secret, 32)
  let public = @x25519.public(secret[:]) catch { _ => raise InvalidPublicKey }
  { secret, public, }
}

///|
pub fn DhKeyPair::generate(rng : &CryptoRng) -> DhKeyPair raise SignalError {
  DhKeyPair::from_secret(random_bytes(rng, 32))
}

///|
/// Returns the private bytes for trusted persistence.
pub fn DhKeyPair::secret(self : DhKeyPair) -> Bytes {
  self.secret
}

///|
pub fn DhKeyPair::agree(
  self : DhKeyPair,
  peer : Bytes,
) -> Bytes raise SignalError {
  require_length(peer, 32)
  @x25519.shared(self.secret[:], peer[:]) catch {
    _ => raise InvalidPublicKey
  }
}

///|
pub fn sha256(data : Bytes) -> Bytes {
  @sha2.hash(data[:], kind=Sha256)
}

///|
pub fn sha512(data : Bytes) -> Bytes {
  @sha2.hash(data[:], kind=Sha512)
}

///|
fn sha256_hasher() -> &@spec.Hash {
  @sha2.Hasher::new(kind=Sha256)
}

///|
pub fn hmac_sha256(key : Bytes, data : Bytes) -> Bytes {
  @hmac.mac(key[:], data[:], sha256_hasher)
}

///|
pub fn hkdf_sha256(
  ikm : Bytes,
  salt : Bytes,
  info : Bytes,
  length : Int32,
) -> Bytes raise SignalError {
  guard length >= 0 && length <= 255 * 32 else {
    raise InvalidKeyLength(expected=255 * 32, actual=length)
  }
  @hkdf.key(ikm[:], sha256_hasher, salt=salt[:], info=info[:], len=length)
}
