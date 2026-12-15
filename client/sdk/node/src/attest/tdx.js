// A TDX quote's TD report, and the boot-chain digest the registry files OS images
// under. Parsing is not verification: read these as facts only once DCAP passed.

import { createHash } from 'node:crypto';
import dcap from '@phala/dcap-qvl';

/** The quote's little-endian version field, or null when it is too short to carry one. */
export const quoteVersion = (raw) => (raw.length >= 2 ? raw.readUInt16LE(0) : null);

/**
 * The TD report fields of a version-4 TDX quote, as hex-free Buffers. Parsing is not
 * verification: read these as facts only once V2 passed.
 */
export function tdReport(raw) {
  const q = dcap.Quote.parse(raw);
  const td = q.report.asTd10();
  if (!td) throw new Error(`the quote carries a ${q.report.type} report, not a TD report`);
  const b = (x) => Buffer.from(x);
  return {
    mrTd: b(td.mrTd),
    mrConfigId: b(td.mrConfigId),
    rtmr0: b(td.rtMr0),
    rtmr1: b(td.rtMr1),
    rtmr2: b(td.rtMr2),
    rtmr3: b(td.rtMr3),
    reportData: b(td.reportData),
  };
}

/** The registry digest of an OS image: SHA-256(MRTD ‖ RTMR1 ‖ RTMR2). */
export function osImageDigest({ mrTd, rtmr1, rtmr2 }) {
  return createHash('sha256').update(mrTd).update(rtmr1).update(rtmr2).digest();
}
