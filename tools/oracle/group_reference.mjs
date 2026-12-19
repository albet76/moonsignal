import assert from 'node:assert/strict';
import {
  groupDecrypt, groupEncrypt, processSenderKeyDistributionMessage,
  ProtocolAddress, SenderKeyDistributionMessage, SenderKeyRecord, SenderKeyStore,
} from '@signalapp/libsignal-client';

class FixtureStore extends SenderKeyStore {
  records = new Map();

  async saveSenderKey(_sender, distribution, record) {
    this.records.set(distribution, record.serialize());
  }

  async getSenderKey(_sender, distribution) {
    const record = this.records.get(distribution);
    return record ? SenderKeyRecord.deserialize(record) : null;
  }
}

export async function runGroupReference() {
  const sender = ProtocolAddress.new('sender', 1);
  const alice = new FixtureStore();
  const bob = new FixtureStore();
  const carol = new FixtureStore();
  const firstEpoch = '10000000-0000-4000-8000-000000000001';
  const nextEpoch = '10000000-0000-4000-8000-000000000002';
  const distribution = await SenderKeyDistributionMessage.create(sender, firstEpoch, alice);
  await processSenderKeyDistributionMessage(sender, distribution, bob);
  await processSenderKeyDistributionMessage(sender, distribution, carol);
  const first = await groupEncrypt(sender, firstEpoch, alice, Buffer.from('one'));
  const second = await groupEncrypt(sender, firstEpoch, alice, Buffer.from('two'));
  const outputs = [
    await groupDecrypt(sender, bob, second.serialize()),
    await groupDecrypt(sender, bob, first.serialize()),
    await groupDecrypt(sender, carol, second.serialize()),
  ];

  const rotation = await SenderKeyDistributionMessage.create(sender, nextEpoch, alice);
  await processSenderKeyDistributionMessage(sender, rotation, bob);
  const next = await groupEncrypt(sender, nextEpoch, alice, Buffer.from('rotated'));
  outputs.push(await groupDecrypt(sender, bob, next.serialize()));
  await assert.rejects(groupDecrypt(sender, carol, next.serialize()));
  return ['group', ...outputs.map((bytes) => Buffer.from(bytes).toString('hex')), 'rejected'].join(' ');
}
