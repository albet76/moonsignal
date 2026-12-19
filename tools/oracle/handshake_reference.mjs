import assert from 'node:assert/strict';
import { createCipheriv, createHash, createHmac, createPrivateKey, createPublicKey,
  decapsulate, hkdfSync } from 'node:crypto';
import { PrivateKey } from '@signalapp/libsignal-client';

// Synthetic keys shared with the MoonBit fixture. All comparisons are local.
const sequence = (offset, length) => Buffer.from(Array.from({ length }, (_, i) => offset + i));
const key = (letter) => PrivateKey.deserialize(Buffer.alloc(32, letter));
const publicBytes = (pair) => Buffer.from(pair.getPublicKey().serialize());
const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const mac = (k, data) => createHmac('sha256', k).update(data).digest();
const hkdf = (hash, data, salt, label, size) =>
  Buffer.from(hkdfSync(hash, data, salt, Buffer.from(label), size));
function counter(n) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(n);
  return bytes;
}

function referenceKem(offset, ciphertext, fingerprint) {
  // RFC 9935 Appendix C.1.3.1, seed-only ML-KEM-1024 PrivateKeyInfo.
  const prefix = Buffer.from('3054020100300b060960864801650304040304428040', 'hex');
  const privateKey = createPrivateKey({
    format: 'der', type: 'pkcs8', key: Buffer.concat([prefix, sequence(offset, 64)]),
  });
  assert.equal(privateKey.asymmetricKeyType, 'ml-kem-1024');
  const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  assert.equal(fingerprint, sha256(spki.subarray(-1568)));
  assert.equal(ciphertext.length, 1568 * 2);
  return decapsulate(privateKey, Buffer.from(ciphertext, 'hex'));
}

// Recreate the MoonSignal profile with libsignal key agreement and Node/OpenSSL.
// The profile-specific HKDF labels and frame encoding are intentional.
export function verifyHandshakes(lines) {
  const alice = key('A');
  const bob = key('B');
  const signed = key('S');
  const once = key('O');
  const ephemeral = PrivateKey.deserialize(sequence(0, 32));
  const ad = Buffer.concat([publicBytes(alice), publicBytes(bob)]);
  const expected = [];
  for (const count of [3, 4]) {
    for (const mode of ['classic', 'fallback', 'once']) {
      expected.push([String(count), mode]);
    }
  }
  assert.equal(lines.length, expected.length);
  for (const [i, line] of lines.entries()) {
    const [type, count, mode, digest, identities, ciphertext, fingerprint] = line.split(' ');
    assert.equal(type, 'handshake');
    assert.deepEqual([count, mode], expected[i]);
    assert.equal(identities, ad.toString('hex'));
    const parts = [
      Buffer.alloc(32, 0xff),
      signed.agree(alice.getPublicKey()),
      bob.agree(ephemeral.getPublicKey()),
      signed.agree(ephemeral.getPublicKey()),
    ];
    if (count === '4') parts.push(once.agree(ephemeral.getPublicKey()));
    if (mode === 'classic') {
      assert.equal(ciphertext, undefined);
      const secret = hkdf('sha256', Buffer.concat(parts), Buffer.alloc(32), 'MoonSignal_X3DH_v1', 32);
      assert.equal(digest, sha256(secret));
    } else {
      parts.push(referenceKem(mode === 'once' ? 64 : 0, ciphertext, fingerprint));
      const secret = hkdf('sha512', Buffer.concat(parts), Buffer.alloc(64),
        'MoonSignal_PQXDH_X25519_SHA512_MLKEM1024_v1', 32);
      assert.equal(digest, sha256(secret));
    }
  }
  console.log('Verified 2 X3DH and 4 PQXDH fixtures with libsignal X25519 and Node/OpenSSL.');
}

export function verifyFrames(lines) {
  const sender = PrivateKey.deserialize(sequence(96, 32));
  const dh = key('B').agree(sender.getPublicKey());
  const root = hkdf('sha256', dh, Buffer.alloc(32, 'R'), 'MoonSignal_DoubleRatchet_Root_v1', 64);
  let chain = root.subarray(32);
  const ad = Buffer.from('context');
  const lengths = [0, 1, 15, 16, 17, 31, 32, 127, 128, 129];
  assert.equal(lines.length, lengths.length);
  for (const [index, size] of lengths.entries()) {
    const messageKey = mac(chain, Buffer.of(1));
    chain = mac(chain, Buffer.of(2));
    const keys = hkdf('sha256', messageKey, Buffer.alloc(32), 'MoonSignal_DoubleRatchet_Message_v1', 80);
    const cipher = createCipheriv('aes-256-cbc', keys.subarray(0, 32), keys.subarray(64));
    const encrypted = Buffer.concat([cipher.update(sequence(0, size)), cipher.final()]);
    const body = Buffer.concat([Buffer.of(1, 1), publicBytes(sender), counter(0), counter(index),
      counter(encrypted.length), encrypted]);
    const tag = mac(keys.subarray(32, 64), Buffer.concat([counter(ad.length), ad, body]));
    const frame = Buffer.concat([body, tag]);
    assert.equal(lines[index], 'frame ' + size + ' ' + frame.toString('hex'));
  }
  console.log('Matched 10 complete MoonSignal ratchet frames against Node/OpenSSL.');
}
