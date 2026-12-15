// The PCRegistry (protocol/GATEWAY-EVIDENCE.md §8): is a record approved for a
// certificate issued at time I? A port of client/registry (check.go, registry.go,
// rpc.go). Deployments are pinned here, as client/registry/deployments.json pins them:
// a verifier never takes the contract address from the party it is verifying.

import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';

// A copy of client/registry/deployments.json (npm run sync-pins; test/pins.test.js
// fails when the two differ).
export const DEPLOYMENTS = JSON.parse(readFileSync(new URL('./pins/deployments.json', import.meta.url), 'utf8'));

export const DEFAULT_RPC = { 16661: 'https://evmrpc.0g.ai', 16602: 'https://evmrpc-testnet.0g.ai' };

const keccak = (b) => Buffer.from(keccak_256(b));
const selector = (sig) => keccak(Buffer.from(sig)).subarray(0, 4);
const SEL_GET_RECORD = selector('getRecord(bytes32)');
const SEL_UNKNOWN_RECORD = selector('UnknownRecord(bytes32)');
// A record's platform: the runtime's name, zero-padded to bytes32 ("dstack"; tapp later).
export const platformId = (name) => Buffer.concat([Buffer.from(name), Buffer.alloc(32 - Buffer.byteLength(name))]);
const PLATFORM_DSTACK = platformId('dstack');

/** keccak256(abi.encode(uint8 kind, bytes32 platform, bytes32 digest, keccak256(scope))). */
export function recordId(kind, digest, scope = Buffer.alloc(0), platform = PLATFORM_DSTACK) {
  const enc = Buffer.alloc(128);
  enc[31] = kind;
  platform.copy(enc, 32);
  Buffer.from(digest).copy(enc, 64);
  keccak(scope).copy(enc, 96);
  return keccak(enc);
}

function decodeRecord(b) {
  if (b.length !== 256) throw new Error(`getRecord returned ${b.length} bytes, want 256`);
  const w = (i) => b.subarray(32 * i, 32 * (i + 1));
  for (const [word, maxLen] of [[0, 1], [4, 8], [5, 8], [6, 8], [7, 8]]) {
    if (w(word).subarray(0, 32 - maxLen).some((x) => x !== 0)) throw new Error(`getRecord word ${word} is out of range`);
  }
  const u64 = (i) => Number(w(i).readBigUInt64BE(24));
  return {
    kind: w(0)[31],
    platform: Buffer.from(w(1)),
    digest: Buffer.from(w(2)),
    scopeHash: Buffer.from(w(3)),
    eff: u64(4),
    ret: u64(5),
    rev: u64(6),
    compromisedFrom: u64(7),
  };
}

export class RpcError extends Error {
  constructor(e) {
    super(`rpc error ${e.code}: ${e.message}`);
    this.data = e.data;
  }
}

/** A minimal JSON-RPC client. fetchImpl defaults to the global fetch. */
export class Rpc {
  constructor(url, { fetchImpl = globalThis.fetch, timeoutMs = 15000 } = {}) {
    Object.assign(this, { url, fetchImpl, timeoutMs, id: 0 });
  }
  async call(method, params) {
    const res = await this.fetchImpl(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new Error(`${method}: HTTP ${res.status}`);
    const env = await res.json();
    if (env.error) throw new RpcError(env.error);
    if (env.result === undefined || env.result === null) throw new Error(`${method}: empty result`);
    return env.result;
  }
  async chainId() {
    return Number(BigInt(await this.call('eth_chainId', [])));
  }
  async block(tag) {
    const b = await this.call('eth_getBlockByNumber', [typeof tag === 'number' ? `0x${tag.toString(16)}` : tag, false]);
    return { number: Number(BigInt(b.number)), timestamp: Number(BigInt(b.timestamp)) };
  }
  async ethCall(to, data, at) {
    const out = await this.call('eth_call', [{ to, data: `0x${data.toString('hex')}` }, `0x${at.toString(16)}`]);
    return Buffer.from(out.replace(/^0x/, ''), 'hex');
  }
}

/**
 * One environment's registry. check() answers for one record; finalized block and
 * block times are read once per instance, so every record of one run agrees.
 */
export class Registry {
  constructor(env, { rpcUrl, rpc, deployments = DEPLOYMENTS, platform = 'dstack' } = {}) {
    this.platform = platformId(platform);
    const e = deployments[env];
    if (!e) throw new Error(`no registry environment ${JSON.stringify(env)}`);
    this.env = env;
    this.chainId = e.chainId;
    this.deployments = e.deployments;
    this.rpc = rpc ?? new Rpc(rpcUrl ?? DEFAULT_RPC[e.chainId]);
    this.blocks = new Map();
  }

  source(dep) {
    return dep ? `${this.env} registry ${dep.address} on chain ${this.chainId}` : `${this.env} registry on chain ${this.chainId}`;
  }

  async #finalized() {
    this.final ??= (async () => {
      const id = await this.rpc.chainId();
      if (id !== this.chainId) throw new Error(`the RPC endpoint serves chain ${id}, not ${this.chainId}`);
      return this.rpc.block('finalized');
    })();
    return this.final;
  }

  async #blockTime(n) {
    if (!this.blocks.has(n)) this.blocks.set(n, this.rpc.block(n).then((b) => b.timestamp));
    return this.blocks.get(n);
  }

  /**
   * @param kind      0 GATEWAY, 1 OS_IMAGE
   * @param digest    Buffer(32)
   * @param issued    the certificate's issuance time, seconds, or null
   * @returns {outcome: 'approved'|'rejected'|'unknown'|'not_covered', detail, source, recordId}
   */
  async check(kind, digest, issued) {
    const id = recordId(kind, digest, Buffer.alloc(0), this.platform);
    const idHex = id.toString('hex');
    const v = (outcome, detail, dep) => ({ outcome, detail, source: this.source(dep), recordId: idHex });
    if (this.deployments.length === 0) return v('not_covered', `the ${this.env} registry has no deployment yet`);
    if (issued === null || issued === undefined) {
      return v('unknown', 'the certificate has no issuance time (no embedded SCT), so no deployment can be chosen');
    }
    let fin, dep, backfilled;
    try {
      fin = await this.#finalized();
      if (this.deployments[0].fromBlock > fin.number) {
        return v('not_covered', `the ${this.env} registry's first deployment (block ${this.deployments[0].fromBlock}) is not final yet`);
      }
      for (const d of this.deployments) {
        if (d.fromBlock > fin.number) break;
        if ((await this.#blockTime(d.fromBlock)) > issued) break;
        dep = d;
      }
      backfilled = !dep;
      dep ??= this.deployments[0];
    } catch (e) {
      return v('unknown', e.message);
    }
    let rec;
    try {
      rec = decodeRecord(await this.rpc.ethCall(dep.address, Buffer.concat([SEL_GET_RECORD, id]), fin.number));
    } catch (e) {
      const rd = e instanceof RpcError && typeof e.data === 'string' ? Buffer.from(e.data.replace(/^0x/, ''), 'hex') : null;
      if (rd?.equals(Buffer.concat([SEL_UNKNOWN_RECORD, id]))) {
        const extra = backfilled ? ` (issued ${iso(issued)}, before its first deployment, and not backfilled)` : '';
        return v('rejected', `record ${idHex} is not in the registry${extra}`, dep);
      }
      return v('unknown', `getRecord(${idHex}) at ${dep.address}, block ${fin.number}: ${e.message}`, dep);
    }
    if (rec.kind !== kind || !rec.platform.equals(this.platform) || !rec.digest.equals(Buffer.from(digest)) || !rec.scopeHash.equals(keccak(Buffer.alloc(0)))) {
      return v('unknown', `record ${idHex} does not hold the key it is filed under`, dep);
    }
    try {
      if (rec.compromisedFrom !== 0) return v('rejected', `record ${idHex} was compromised from block ${rec.compromisedFrom}`, dep);
      if (rec.rev !== 0) return v('rejected', `record ${idHex} was revoked at block ${rec.rev}`, dep);
      if (rec.eff > fin.number) return v('rejected', `record ${idHex} takes effect at block ${rec.eff}, after the finalized block ${fin.number}`, dep);
      if (backfilled) {
        return v('approved', `issued ${iso(issued)}, before the ${this.env} registry's first deployment: backfilled record ${idHex}, effective from block ${rec.eff}`, dep);
      }
      const effAt = await this.#blockTime(rec.eff);
      if (effAt > issued) {
        return v('rejected', `record ${idHex} took effect at block ${rec.eff} (${iso(effAt)}), after the certificate was issued (${iso(issued)})`, dep);
      }
      if (rec.ret !== 0) {
        const retAt = await this.#blockTime(rec.ret);
        if (retAt <= issued) {
          return v('rejected', `record ${idHex} was retired at block ${rec.ret} (${iso(retAt)}), before the certificate was issued (${iso(issued)})`, dep);
        }
      }
    } catch (e) {
      return v('unknown', e.message, dep);
    }
    const retired = rec.ret !== 0 ? `, retired at block ${rec.ret} (after issuance; still trusted)` : '';
    return v('approved', `record ${idHex}, effective from block ${rec.eff}${retired}`, dep);
  }
}

const iso = (s) => new Date(s * 1000).toISOString().replace(/\.000Z$/, 'Z');
