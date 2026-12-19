///|
pub let mlkem1024_public_size : Int32 = 1568

///|
pub let mlkem1024_ciphertext_size : Int32 = 1568

///|
pub struct MlKem1024KeyPair {
  priv key : @mlkem.PrivateKey
  public : Bytes
}

///|
pub fn MlKem1024KeyPair::from_seed(
  seed : Bytes,
) -> MlKem1024KeyPair raise SignalError {
  require_length(seed, 64)
  let key = @mlkem.PrivateKey::from_seed(kind=K1024, seed[:]) catch {
    _ => raise InvalidPreKey
  }
  { key, public: key.encapsulation_key().bytes(), }
}

///|
pub fn MlKem1024KeyPair::generate(
  rng : &CryptoRng,
) -> MlKem1024KeyPair raise SignalError {
  MlKem1024KeyPair::from_seed(random_bytes(rng, 64))
}

///|
/// Returns (ciphertext, shared secret).
pub fn mlkem1024_encapsulate(
  public_key : Bytes,
  rng : &CryptoRng,
) -> (Bytes, Bytes) raise SignalError {
  require_length(public_key, mlkem1024_public_size)
  let public = @mlkem.PublicKey::new(kind=K1024, public_key[:]) catch {
    _ => raise InvalidPublicKey
  }
  let seed = random_bytes(rng, 32)
  let encapsulated = public.encapsulate_with(seed[:]) catch {
    _ => raise InvalidPublicKey
  }
  (encapsulated.ciphertext, encapsulated.secret)
}

///|
/// FIPS 203 implicit rejection returns a replacement secret for altered
/// ciphertexts of the correct length. Authenticate before accepting the session.
pub fn MlKem1024KeyPair::decapsulate(
  self : MlKem1024KeyPair,
  ciphertext : Bytes,
) -> Bytes raise SignalError {
  require_length(ciphertext, mlkem1024_ciphertext_size)
  self.key.decapsulate(ciphertext[:]) catch {
    _ => raise InvalidCiphertext
  }
}

///|
fn sha512_hasher() -> &@spec.Hash {
  @sha2.Hasher::new(kind=Sha512)
}

///|
pub fn hkdf_sha512(
  ikm : Bytes,
  salt : Bytes,
  info : Bytes,
  length : Int32,
) -> Bytes raise SignalError {
  guard length >= 0 && length <= 255 * 64 else {
    raise InvalidKeyLength(expected=255 * 64, actual=length)
  }
  @hkdf.key(ikm[:], sha512_hasher, salt=salt[:], info=info[:], len=length)
}
