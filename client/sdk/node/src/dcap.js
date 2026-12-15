// V2: DCAP verification of the quote, with go-tdx-guest's semantics as
// protocol/GATEWAY-EVIDENCE.md §6.2 and §7 define them, on top of @phala/dcap-qvl
// (the pure-JS verifier; it checks the QE identity policy and the TDX module, which
// the WASM @phala/dcap-qvl-node ≤0.3.3 does not, GHSA-796p-j2gh-9m2q).
//
// Two sources of collateral:
//   - a capture archived with an evidence record (§5.2), evaluated at the §7 time;
//   - Intel PCS now (live checks), evaluated now.

import dcap from '@phala/dcap-qvl';
import { AsnConvert } from '@peculiar/asn1-schema';
import { CertificateList } from '@peculiar/asn1-x509';
import { quoteVersion } from './quote.js';

/** A check that could not run (the outcome is incomplete, not fail). */
export class CannotVerify extends Error {}

const ACCEPTED = 'UpToDate'; // §6.2: for the platform and the QE alike (dcap-qvl merges the two)

/**
 * Verifies raw against a collateral object (dcap-qvl's shape) at nowSecs. Returns the
 * VerifiedReport; throws on a verification failure, including a TCB status other than
 * UpToDate.
 */
export function verifyQuote(raw, collateral, nowSecs) {
  const v = quoteVersion(raw);
  if (v !== 4) throw new CannotVerify(`quote version ${v}; only version 4 is defined (§3.3)`);
  const r = dcap.verify(raw, collateral, nowSecs);
  if (r.status !== ACCEPTED) {
    const adv = r.advisory_ids?.length ? ` (${r.advisory_ids.join(', ')})` : '';
    throw new Error(`TCB status is ${r.status}${adv}, want ${ACCEPTED}`);
  }
  return r;
}

/** Collateral from Intel PCS (or a PCCS at pccsUrl), fetched now. */
export async function fetchCollateral(raw, { pccsUrl = dcap.INTEL_PCS_URL, signal } = {}) {
  return dcap.getCollateral(pccsUrl, raw, { signal });
}

// ---- archived captures (§5.2) ----

const header = (r, ...names) => {
  for (const [k, v] of Object.entries(r.headers || {})) {
    if (names.some((n) => n.toLowerCase() === k.toLowerCase())) return decodeURIComponent(v);
  }
  throw new CannotVerify(`${r.url} has no ${names[0]} header`);
};

// The raw text of a top-level member of a JSON object, so a signature over Intel's
// exact bytes is checked against those bytes, not a re-serialization of them.
export function rawMember(text, key) {
  const obj = JSON.parse(text);
  if (!obj || typeof obj !== 'object' || !Object.hasOwn(obj, key)) throw new CannotVerify(`no "${key}" member`);
  const needle = JSON.stringify(key);
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      const start = i;
      for (i++; text[i] !== '"'; i++) if (text[i] === '\\') i++;
      if (depth === 1 && text.slice(start, i + 1) === needle) {
        let j = i + 1;
        while (/\s/.test(text[j])) j++;
        if (text[j] !== ':') continue;
        j++;
        while (/\s/.test(text[j])) j++;
        const from = j;
        let d = 0;
        for (; j < text.length; j++) {
          const cj = text[j];
          if (cj === '"') {
            for (j++; text[j] !== '"'; j++) if (text[j] === '\\') j++;
          } else if (cj === '{' || cj === '[') d++;
          else if (cj === '}' || cj === ']') {
            if (d === 0) break;
            d--;
            if (d === 0) {
              j++;
              break;
            }
          } else if (cj === ',' && d === 0) break;
        }
        return text.slice(from, j).trim();
      }
    } else if (c === '{' || c === '[') depth++;
    else if (c === '}' || c === ']') depth--;
  }
  throw new CannotVerify(`no "${key}" member`);
}

function crlDates(der) {
  let crl;
  try {
    crl = AsnConvert.parse(der, CertificateList);
  } catch (e) {
    throw new CannotVerify(`not a CRL: ${e.message}`);
  }
  const t = crl.tbsCertList;
  if (!t.nextUpdate) throw new CannotVerify('the CRL has no nextUpdate');
  return [t.thisUpdate.getTime() / 1000, t.nextUpdate.getTime() / 1000];
}

const secs = (s, what) => {
  const t = Date.parse(s);
  if (Number.isNaN(t)) throw new CannotVerify(`${what} has no readable date`);
  return t / 1000;
};

/**
 * A capture file as dcap-qvl collateral, and the window it vouches for: from the latest
 * Intel issue date in it (`issued`) to the earliest nextUpdate (`next`), in seconds.
 * Throws CannotVerify when it lacks an item or an item is unreadable.
 */
export function captureCollateral(captureBytes) {
  let cap;
  try {
    cap = JSON.parse(Buffer.from(captureBytes).toString('utf8'));
  } catch (e) {
    throw new CannotVerify(`collateral capture: ${e.message}`);
  }
  const responses = Array.isArray(cap?.responses) ? cap.responses : [];
  let issued = -Infinity;
  let next = Infinity;
  let nextItem = '';
  const window = (kind, i, n) => {
    if (i > issued) issued = i;
    if (n < next) [next, nextItem] = [n, kind];
  };
  const items = {};
  for (const r of responses) {
    const body = Buffer.from(r.body_base64 || '', 'base64');
    if (r.url.includes('/tdx/certification/v4/tcb?')) {
      const j = JSON.parse(body.toString('utf8'));
      window('TCB Info', secs(j?.tcbInfo?.issueDate, 'TCB Info'), secs(j?.tcbInfo?.nextUpdate, 'TCB Info'));
      if (r.status === 200) items.tcb = r;
    } else if (r.url.includes('/tdx/certification/v4/qe/identity')) {
      const j = JSON.parse(body.toString('utf8'));
      window('QE Identity', secs(j?.enclaveIdentity?.issueDate, 'QE Identity'), secs(j?.enclaveIdentity?.nextUpdate, 'QE Identity'));
      if (r.status === 200) items.qe = r;
    } else {
      const [i, n] = crlDates(body);
      window(`the CRL at ${r.url}`, i, n);
      if (r.status === 200) items[r.url.includes('/pckcrl?') ? 'pckCrl' : 'rootCrl'] = r;
    }
  }
  const missing = [['tcb', 'TCB Info'], ['qe', 'QE Identity'], ['pckCrl', 'the PCK CRL'], ['rootCrl', 'the root CA CRL']]
    .filter(([k]) => !items[k])
    .map(([, name]) => name);
  if (missing.length) throw new CannotVerify(`the capture lacks ${missing.join(', ')}`);

  const body = (r) => Buffer.from(r.body_base64, 'base64');
  const tcbText = body(items.tcb).toString('utf8');
  const qeText = body(items.qe).toString('utf8');
  const collateral = {
    pck_crl_issuer_chain: header(items.pckCrl, 'Sgx-Pck-Crl-Issuer-Chain'),
    root_ca_crl: Array.from(body(items.rootCrl)),
    pck_crl: Array.from(body(items.pckCrl)),
    tcb_info_issuer_chain: header(items.tcb, 'Tcb-Info-Issuer-Chain', 'Sgx-Tcb-Info-Issuer-Chain'),
    tcb_info: rawMember(tcbText, 'tcbInfo'),
    tcb_info_signature: Array.from(Buffer.from(JSON.parse(tcbText).signature, 'hex')),
    qe_identity_issuer_chain: header(items.qe, 'Sgx-Enclave-Identity-Issuer-Chain'),
    qe_identity: rawMember(qeText, 'enclaveIdentity'),
    qe_identity_signature: Array.from(Buffer.from(JSON.parse(qeText).signature, 'hex')),
    pck_certificate_chain: null,
  };
  return { collateral, issued, next, nextItem };
}

/**
 * V2 with one archived capture: DCAP at t = max(floorSecs, issued) (§7). Returns
 * { time } on success; throws CannotVerify when the capture cannot vouch for t, and
 * any other Error when the quote fails.
 */
export function verifyArchived(raw, captureBytes, floorSecs) {
  const v = quoteVersion(raw);
  if (v !== 4) throw new CannotVerify(`quote version ${v}; only version 4 is defined (§3.3)`);
  const { collateral, issued, next, nextItem } = captureCollateral(captureBytes);
  const t = Math.max(floorSecs, issued);
  if (!(t < next)) {
    throw new CannotVerify(
      `the capture expired at ${iso(next)} (${nextItem} nextUpdate), not after the evaluation time ${iso(t)}`,
    );
  }
  verifyQuote(raw, collateral, Math.floor(t));
  return { time: t };
}

export const iso = (s) => new Date(s * 1000).toISOString().replace(/\.000Z$/, 'Z');
