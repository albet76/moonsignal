import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Fingerprint, PublicKey } from '@signalapp/libsignal-client';
import { runGroupReference } from './group_reference.mjs';
import { verifyHandshakes, verifyFrames } from './handshake_reference.mjs';

const repository = fileURLToPath(new URL('../..', import.meta.url));
const result = spawnSync('moon', ['run', 'tools/oracle'], {
  cwd: repository,
  encoding: 'utf8',
});
if (result.error) throw result.error;
assert.equal(result.status, 0, result.stderr);
const fixtures = result.stdout.trim().split(/\r?\n/);
const extra = fixtures.splice(4);
verifyHandshakes(extra.filter(line => line.startsWith('handshake ')));
verifyFrames(extra.filter(line => line.startsWith('frame ')));
assert.equal(extra.length, 16);
const groupLine = fixtures.pop();
const fingerprintLine = fixtures.pop();
assert.equal(fixtures.length, 2, 'expected both XEdDSA sign branches');

for (const line of fixtures) {
  const [kind, key, body, signature] = line.split(' ');
  assert.equal(kind, 'xeddsa');
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.match(body, /^[0-9a-f]+$/);
  assert.match(signature, /^[0-9a-f]{128}$/);
  const publicKey = PublicKey.deserialize(Buffer.from('05' + key, 'hex'));
  const message = Buffer.from(body, 'hex');
  const signed = Buffer.from(signature, 'hex');
  assert.equal(publicKey.verify(message, signed), true);
  const changed = Buffer.from(message);
  changed[0] ^= 1;
  assert.equal(publicKey.verify(changed, signed), false);
}
console.log('libsignal accepted both MoonSignal XEdDSA fixtures and rejected the altered messages.');

const [kind, alice, bob, display, scan] = fingerprintLine.split(' ');
assert.equal(kind, 'fingerprint');
const aliceKey = PublicKey.deserialize(Buffer.from('05' + alice, 'hex'));
const bobKey = PublicKey.deserialize(Buffer.from('05' + bob, 'hex'));
const expected = Fingerprint.new(5200, 2, Buffer.from('alice'), aliceKey, Buffer.from('bob'), bobKey);
assert.equal(display, expected.displayableFingerprint().toString());
assert.equal(scan, Buffer.from(expected.scannableFingerprint().toBuffer()).toString('hex'));
console.log('libsignal matched the 60-digit and binary safety-number fixtures.');

assert.equal(groupLine, await runGroupReference());
console.log('libsignal matched group delivery order and membership rotation outcomes.');
