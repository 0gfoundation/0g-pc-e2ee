// Verifies a certificate from archived evidence records (GATEWAY-EVIDENCE.md §6),
// offline: V2 with each record's own collateral capture at the §7 time.

import { createHash } from 'node:crypto';
import { verifyRecord, certStatus, pass, fail, incomplete } from './record.js';
import { verifyArchived, CannotVerify, iso } from '../attest/dcap.js';

/**
 * @param store  MapStore/DirStore rooted at the domain's directory (§5.1)
 * @param cfg    {
 *   verifyTimestamp?(digest: Buffer, bundle: Buffer) => { time: secs, signer },
 *   releases?: [{label, content}], loadReleases?() => Promise<[{label, content}]>,
 *   osImages?: [{name, mrtd, rtmr1, rtmr2}],
 *   registry?: Registry (registry.js), or anything with an async check(kind, digest, issuedSecs|null),
 * }
 */
export async function verifyArchivedCert(store, domain, certSha256, cfg = {}) {
  if (!/^[0-9a-f]{64}$/.test(certSha256)) throw new Error(`certificate digest ${JSON.stringify(certSha256)} is not 64 lowercase hex digits`);
  const records = [];
  for (const e of store.list(certSha256)) {
    if (!e.dir || e.name.startsWith('.')) continue;
    const dir = `${certSha256}/${e.name}`;
    records.push(
      await verifyRecord({
        domain,
        certDir: certSha256,
        quoteDir: e.name,
        read: (name) => store.read(`${dir}/bundle/${name}`),
        checkQuote: async (raw, quoteJson, notBefore, r) => checkQuote(store, dir, raw, quoteJson, notBefore, cfg, r),
        readAppCompose: async (hash) => store.read(`app-compose/${hash}.json`),
        cfg,
      }),
    );
  }
  return { domain, certSha256, status: certStatus(records), records };
}

const jsonFiles = (store, dir) =>
  store
    .list(dir)
    .filter((e) => !e.dir && e.name.endsWith('.json') && !e.name.startsWith('.'))
    .map((e) => e.name);

function checkQuote(store, dir, raw, quoteJson, notBefore, cfg, r) {
  // When the quote existed by (§7). Without it the capture is evaluated as of the leaf,
  // which can fail the quote but cannot pass it.
  const { time: ts, note } = quoteTimestamp(store, dir, quoteJson, cfg, r);
  const floor = ts !== null && ts > notBefore ? ts : notBefore;
  const names = jsonFiles(store, `${dir}/collateral`);
  if (names.length === 0) return incomplete('the record has no collateral capture');
  const fails = [];
  const incompletes = [];
  for (const n of names) {
    try {
      const { time } = verifyArchived(raw, store.read(`${dir}/collateral/${n}`), floor);
      r.dcapTime = time;
      r.capture = n;
      if (ts === null) {
        return incomplete(`DCAP verifies with collateral/${n} at ${iso(time)}, but ${note}, so the capture may be older than the quote (§7)`);
      }
      return pass(`DCAP verified with collateral/${n} at ${iso(time)}; quote timestamped by ${iso(ts)} (${r.timestampFile})`);
    } catch (e) {
      (e instanceof CannotVerify ? incompletes : fails).push(`${n}: ${e.message}`);
    }
  }
  if (fails.length) return fail([...fails, ...incompletes].join('; '));
  return incomplete(incompletes.join('; '));
}

function quoteTimestamp(store, dir, quoteJson, cfg, r) {
  if (!cfg.verifyTimestamp) return { time: null, note: 'timestamps were not checked' };
  const names = jsonFiles(store, `${dir}/timestamps`).filter((n) => n.endsWith('.sigstore.json'));
  if (names.length === 0) return { time: null, note: 'the record has no timestamp' };
  const digest = createHash('sha256').update(quoteJson).digest();
  const why = [];
  for (const n of names) {
    try {
      const { time, signer } = cfg.verifyTimestamp(digest, store.read(`${dir}/timestamps/${n}`));
      if (r.timestamp === undefined || time < r.timestamp) Object.assign(r, { timestamp: time, timestampFile: n, timestampSigner: signer });
    } catch (e) {
      why.push(`${n}: ${String(e.message).split('\n')[0]}`);
    }
  }
  if (r.timestamp === undefined) return { time: null, note: `no timestamp verifies (${why.join('; ')})` };
  return { time: r.timestamp, note: '' };
}
