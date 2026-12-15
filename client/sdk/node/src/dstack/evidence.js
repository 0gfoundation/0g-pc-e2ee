// The evidence bundle dstack-ingress serves at /evidences/ (protocol/GATEWAY-EVIDENCE.md
// §3): the manifest sha256sum.txt, quote.json, and the binding between them.

import { createHash } from 'node:crypto';

const LINE = /^([0-9a-fA-F]{64}) ([ *])(.*)$/;

export class ManifestError extends Error {}

/**
 * @param {Uint8Array|string} bytes
 * @returns {Map<string, string>} name -> lowercase hex SHA-256
 */
export function parseManifest(bytes) {
  const text = typeof bytes === 'string' ? bytes : new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const out = new Map();
  for (let line of text.split('\n')) {
    line = line.replace(/\r+$/, '');
    if (line.trim() === '') continue;
    if (line.startsWith('\\')) throw new ManifestError(`escaped name (GNU "\\" marker): ${JSON.stringify(line)}`);
    const m = LINE.exec(line);
    if (!m) throw new ManifestError(`not "<digest> <mode><name>": ${JSON.stringify(line)}`);
    const [, digest, , name] = m;
    checkName(name);
    if (out.has(name)) throw new ManifestError(`duplicate name ${JSON.stringify(name)}`);
    out.set(name, digest.toLowerCase());
  }
  if (out.size === 0) throw new ManifestError('the manifest lists no file');
  return out;
}

function checkName(name) {
  if (name === '' || name === '.' || name === '..' || name.startsWith('-') || name.includes('/') || name.includes('\\')) {
    throw new ManifestError(`not a plain basename: ${JSON.stringify(name)}`);
  }
}

/** The members §3.2 requires (and forbids) for a domain. */
export function checkRequiredNames(manifest, domain) {
  for (const required of [`cert-${domain}.pem`, 'acme-account.json']) {
    if (!manifest.has(required)) throw new ManifestError(`${required} is not listed`);
  }
  if (manifest.has('quote.json')) throw new ManifestError('quote.json is listed, and must not be');
}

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
