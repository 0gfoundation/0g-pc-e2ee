// The certificate file (protocol/GATEWAY-EVIDENCE.md §3.5) and the leaf's issuance
// time from its embedded SCTs (§8, "Issuance time").

import { createHash, X509Certificate } from 'node:crypto';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate } from '@peculiar/asn1-x509';

const SCT_LIST_OID = '1.3.6.1.4.1.11129.2.4.2';

/** DER bytes of every PEM CERTIFICATE block, in order. */
export function pemCertificates(text) {
  const s = typeof text === 'string' ? text : new TextDecoder().decode(text);
  const out = [];
  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  for (let m; (m = re.exec(s)); ) out.push(Buffer.from(m[1].replace(/\s+/g, ''), 'base64'));
  return out;
}

export const sha256hex = (b) => createHash('sha256').update(b).digest('hex');

/** The leaf names `domain` as a DNS name (case-insensitive); a wildcard does not satisfy it. */
export function leafNamesDomain(der, domain) {
  const san = new X509Certificate(der).subjectAltName || '';
  const want = `dns:${domain.toLowerCase()}`;
  return san.split(/,\s*/).some((entry) => entry.toLowerCase() === want);
}

export function notBeforeSecs(der) {
  return Math.floor(Date.parse(new X509Certificate(der).validFrom) / 1000);
}

/**
 * The earliest timestamp among the leaf's embedded version-1 SCTs, in seconds, or
 * null when it carries none. The SCT signatures are not verified (§8: they are part
 * of what the CA signed).
 */
export function issuanceSecs(der) {
  const cert = AsnConvert.parse(der, Certificate);
  const ext = (cert.tbsCertificate.extensions || []).find((e) => e.extnID === SCT_LIST_OID);
  if (!ext) return null;
  // extnValue holds a DER OCTET STRING, which holds the TLS-encoded SCT list (RFC 6962 §3.3).
  let b = Buffer.from(ext.extnValue.buffer);
  b = derOctetString(b);
  if (b.length < 2) return null;
  const total = b.readUInt16BE(0);
  let p = 2;
  const end = Math.min(2 + total, b.length);
  let earliest = null;
  while (p + 2 <= end) {
    const len = b.readUInt16BE(p);
    p += 2;
    const sct = b.subarray(p, p + len);
    p += len;
    if (sct.length < 41 || sct[0] !== 0) continue; // v1 only: version 0, log id 32, timestamp 8
    const ms = Number(sct.readBigUInt64BE(33));
    const s = Math.floor(ms / 1000);
    if (earliest === null || s < earliest) earliest = s;
  }
  return earliest;
}

function derOctetString(b) {
  if (b[0] !== 0x04) return b;
  let len = b[1];
  let off = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | b[2 + i];
    off = 2 + n;
  }
  return b.subarray(off, off + len);
}
