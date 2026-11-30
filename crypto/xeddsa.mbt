///|
let field_prime : BigInt = (1N << 255) - 19N

///|
let group_order : BigInt = (1N << 252) + 27742317777372353535851937790883648493N

///|
let edwards_d : BigInt = 37095705934669439343138083508754565189542113879843219016388785533085940283555N

///|
let square_root_of_minus_one : BigInt = 19681161376707505956807079304988542015446066515923890162744021073123829784752N

///|
fn field(n : BigInt) -> BigInt {
  let reduced = n % field_prime
  if reduced < 0N {
    reduced + field_prime
  } else {
    reduced
  }
}

///|
fn field_inverse(n : BigInt) -> BigInt {
  n.pow(field_prime - 2N, modulus=field_prime)
}

///|
fn from_le(data : Bytes) -> BigInt {
  BigInt::from_octets(
    Bytes::makei(data.length(), i => data[data.length() - 1 - i])[:],
  )
}

///|
fn to_le(value : BigInt) -> Bytes {
  let big = value.to_octets(length=32)
  Bytes::makei(32, i => big[31 - i])
}

///|
/// Extended Edwards coordinates, with x=X/Z, y=Y/Z and T=XY/Z.
priv struct EdwardsPoint {
  x : BigInt
  y : BigInt
  z : BigInt
  t : BigInt
}

///|
fn affine(x : BigInt, y : BigInt) -> EdwardsPoint {
  { x, y, z: 1N, t: field(x * y), }
}

///|
let base_point : EdwardsPoint = affine(
  15112221349535400772501151409588531511454012693041857206046113283949847762202N,
  46316835694926478169428394003475163141307993866256225615783033603165251855960N,
)

///|
fn EdwardsPoint::add(p : EdwardsPoint, q : EdwardsPoint) -> EdwardsPoint {
  let a = field((p.y - p.x) * (q.y - q.x))
  let b = field((p.y + p.x) * (q.y + q.x))
  let c = field(2N * edwards_d * p.t * q.t)
  let d = field(2N * p.z * q.z)
  let e = b - a
  let f = d - c
  let g = d + c
  let h = b + a
  { x: field(e * f), y: field(g * h), z: field(f * g), t: field(e * h), }
}

///|
fn EdwardsPoint::scale(point : EdwardsPoint, scalar : BigInt) -> EdwardsPoint {
  let mut result = affine(0N, 1N)
  let mut power = point
  for i in 0..<255 {
    if ((scalar >> i) & 1N) == 1N {
      result = result.add(power)
    }
    power = power.add(power)
  }
  result
}

///|
fn EdwardsPoint::is_identity(p : EdwardsPoint) -> Bool {
  p.x == 0N && p.y == p.z
}

///|
fn EdwardsPoint::encode(p : EdwardsPoint) -> Bytes {
  let inverse = field_inverse(p.z)
  let y = field(p.y * inverse)
  let sign = field(p.x * inverse) & 1N
  to_le(y | (sign << 255))
}

///|
fn convert_montgomery(public_key : Bytes) -> EdwardsPoint? {
  guard public_key.length() == 32 else { return None }
  let u = from_le(public_key)
  guard u < field_prime - 1N else { return None }
  let y = field((u - 1N) * field_inverse(u + 1N))
  let y_squared = field(y * y)
  let x_squared = field(
    (y_squared - 1N) * field_inverse(field(edwards_d * y_squared + 1N)),
  )
  let candidate = x_squared.pow((field_prime + 3N) / 8N, modulus=field_prime)
  let x = if field(candidate * candidate) == x_squared {
    candidate
  } else {
    field(candidate * square_root_of_minus_one)
  }
  guard field(x * x) == x_squared else { return None }
  let point = affine(if (x & 1N) == 1N { field_prime - x } else { x }, y)
  guard !point.is_identity() && point.scale(group_order).is_identity() else {
    return None
  }
  Some(point)
}

///|
/// Signal XEdDSA §3 randomized signing with a clamped X25519 private key.
/// The BigInt implementation is intended for milestone validation and has
/// variable timing when processing private scalars.
pub fn xeddsa_sign(
  key : DhKeyPair,
  message : Bytes,
  rng : &CryptoRng,
) -> Bytes raise SignalError {
  let clamped = Bytes::makei(32, i => {
    match i {
      0 => key.secret[0] & b'\xf8'
      31 => (key.secret[31] & b'\x7f') | b'\x40'
      _ => key.secret[i]
    }
  })
  let scalar = from_le(clamped)
  let raw_public = base_point.scale(scalar).encode()
  let a = if (raw_public[31] & b'\x80') == b'\x00' {
    scalar % group_order
  } else {
    group_order - scalar % group_order
  }
  let public = Bytes::makei(32, i => {
    if i == 31 {
      raw_public[i] & b'\x7f'
    } else {
      raw_public[i]
    }
  })
  let prefix = b"\xfe" + Bytes::make(31, b'\xff')
  let nonce = random_bytes(rng, 64)
  let r = from_le(sha512(prefix + to_le(a) + message + nonce)) % group_order
  let encoded_r = base_point.scale(r).encode()
  let h = from_le(sha512(encoded_r + public + message)) % group_order
  encoded_r + to_le((r + h * a) % group_order)
}

///|
pub fn xeddsa_verify(
  public_key : Bytes,
  message : Bytes,
  signature : Bytes,
) -> Bool {
  guard signature.length() == 64 else { return false }
  guard convert_montgomery(public_key) is Some(point) else { return false }
  let encoded_r = signature[:32].to_owned()
  let s = from_le(signature[32:].to_owned())
  guard s < 1N << 253 else { return false }
  let h = from_le(sha512(encoded_r + point.encode() + message)) % group_order
  let check = base_point.scale(s).add(point.scale(group_order - h))
  ct_eq(check.encode(), encoded_r)
}
