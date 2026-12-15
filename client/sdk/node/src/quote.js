// quote.json (protocol/GATEWAY-EVIDENCE.md §3.3) and the TDX quote it carries.

import { createHash } from 'node:crypto';
import dcap from '@phala/dcap-qvl';

const HEX = /^(?:[0-9a-fA-F]{2})*$/;

/** The raw quote in a quote.json, or a thrown Error saying why there is none. */
export function decodeQuoteJson(bytes) {
  let j;
  try {
    j = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch (e) {
    throw new Error(`quote.json is not JSON: ${e.message}`);
  }
  if (typeof j?.quote !== 'string' || j.quote === '') throw new Error('quote.json has no "quote" field');
  if (!HEX.test(j.quote)) throw new Error('quote.json\'s quote is not hex');
  return Buffer.from(j.quote, 'hex');
}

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

/**
 * V3: report_data = SHA-256(manifest) ‖ 0×32. Returns null when it holds, otherwise
 * what differs.
 */
export function checkReportData(reportData, manifest) {
  const want = createHash('sha256').update(manifest).digest();
  if (!reportData.subarray(0, 32).equals(want)) {
    return `report_data binds ${reportData.subarray(0, 32).toString('hex')}, the manifest hashes to ${want.toString('hex')}`;
  }
  const i = reportData.subarray(32).findIndex((x) => x !== 0);
  if (i >= 0) return `report_data padding byte ${32 + i} is 0x${reportData[32 + i].toString(16).padStart(2, '0')}, want zero`;
  return null;
}
