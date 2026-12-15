// The registry verdict (GATEWAY-EVIDENCE.md §8) against a fake chain: the cases
// client/registry's Check distinguishes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { Registry, RpcError, recordId } from '../src/attest/registry.js';

const DIGEST = Buffer.alloc(32, 0xab);
const ADDR = '0x0000000000000000000000000000000000000001';
const DEPLOYMENTS = { test: { chainId: 7, deployments: [{ address: ADDR, fromBlock: 100, toBlock: null }] } };
const time = (n) => 1_000_000 + n * 10; // block n is at this second

function word(v) {
  const w = Buffer.alloc(32);
  w.writeBigUInt64BE(BigInt(v), 24);
  return w;
}
function encode({ kind = 0, digest = DIGEST, eff = 150, ret = 0, rev = 0, compromisedFrom = 0 } = {}) {
  const platform = Buffer.concat([Buffer.from('dstack'), Buffer.alloc(26)]);
  return Buffer.concat([word(kind), platform, digest, Buffer.from(keccak_256(new Uint8Array())), word(eff), word(ret), word(rev), word(compromisedFrom)]);
}

function fakeRpc({ chainId = 7, finalized = 1000, record, calls = [] } = {}) {
  return {
    chainId: async () => chainId,
    block: async (tag) => {
      const n = tag === 'finalized' ? finalized : tag;
      return { number: n, timestamp: time(n) };
    },
    ethCall: async (to, data, at) => {
      calls.push({ to, data, at });
      if (!record) {
        const sel = Buffer.from(keccak_256(new TextEncoder().encode('UnknownRecord(bytes32)'))).subarray(0, 4);
        throw new RpcError({ code: 3, message: 'execution reverted', data: `0x${Buffer.concat([sel, data.subarray(4)]).toString('hex')}` });
      }
      return encode(record);
    },
  };
}

const check = (rpc, issued, env = 'test', deployments = DEPLOYMENTS) => new Registry(env, { rpc, deployments }).check(0, DIGEST, issued);

test('record id matches the contract encoding', () => {
  // keccak256(abi.encode(uint8 0, bytes32 "dstack", digest, keccak256(""))), computed by hand.
  const enc = Buffer.alloc(128);
  Buffer.from('dstack').copy(enc, 32);
  DIGEST.copy(enc, 64);
  Buffer.from(keccak_256(new Uint8Array())).copy(enc, 96);
  assert.equal(recordId(0, DIGEST).toString('hex'), Buffer.from(keccak_256(enc)).toString('hex'));
});

test('no deployment: not covered', async () => {
  const v = await check(fakeRpc(), time(500), 'mainnet', { mainnet: { chainId: 16661, deployments: [] } });
  assert.equal(v.outcome, 'not_covered');
});

test('no issuance time: unknown', async () => {
  assert.equal((await check(fakeRpc({ record: {} }), null)).outcome, 'unknown');
});

test('wrong chain: unknown', async () => {
  const v = await check(fakeRpc({ chainId: 8, record: {} }), time(500));
  assert.equal(v.outcome, 'unknown');
  assert.match(v.detail, /chain 8, not 7/);
});

test('in force at issuance: approved, read at the finalized block', async () => {
  const calls = [];
  const v = await check(fakeRpc({ record: { eff: 150 }, calls }), time(500));
  assert.equal(v.outcome, 'approved', v.detail);
  assert.equal(calls[0].at, 1000);
});

test('absent: rejected', async () => {
  const v = await check(fakeRpc({ record: null }), time(500));
  assert.equal(v.outcome, 'rejected');
  assert.match(v.detail, /not in the registry/);
});

test('effective after issuance: rejected', async () => {
  assert.equal((await check(fakeRpc({ record: { eff: 600 } }), time(500))).outcome, 'rejected');
});

test('not yet final: rejected', async () => {
  assert.equal((await check(fakeRpc({ record: { eff: 1001 } }), time(500))).outcome, 'rejected');
});

test('revoked or compromised: rejected whenever issued', async () => {
  assert.equal((await check(fakeRpc({ record: { rev: 700 } }), time(500))).outcome, 'rejected');
  assert.equal((await check(fakeRpc({ record: { compromisedFrom: 900 } }), time(500))).outcome, 'rejected');
});

test('retired before issuance: rejected; after: still approved', async () => {
  assert.equal((await check(fakeRpc({ record: { ret: 400 } }), time(500))).outcome, 'rejected');
  const v = await check(fakeRpc({ record: { ret: 600 } }), time(500));
  assert.equal(v.outcome, 'approved');
  assert.match(v.detail, /still trusted/);
});

test('issued before the first deployment: the backfilled record decides', async () => {
  const v = await check(fakeRpc({ record: { eff: 150 } }), time(50));
  assert.equal(v.outcome, 'approved');
  assert.match(v.detail, /backfilled/);
});

test('a record that does not hold its key: unknown', async () => {
  assert.equal((await check(fakeRpc({ record: { digest: Buffer.alloc(32, 1) } }), time(500))).outcome, 'unknown');
});
