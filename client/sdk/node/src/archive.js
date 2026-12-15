// Verifies a certificate from evidence records (protocol/GATEWAY-EVIDENCE.md §6): a
// port of client/evidence/archive.go. Every record is untrusted input; each is checked
// from its bytes, and a failing record never hides a passing one.
//
// The same V1–V6 run for a live endpoint (live.js), with the bundle fetched from it
// and collateral fetched now; this file is also where the steps are defined.

import { createHash } from 'node:crypto';
import { parseManifest, checkRequiredNames } from './manifest.js';
import { pemCertificates, sha256hex, leafNamesDomain, notBeforeSecs, issuanceSecs } from './cert.js';
import { decodeQuoteJson, quoteVersion, tdReport, checkReportData } from './quote.js';
import { replayRtmr3, composeHashOf, bootIdentity, NoEventLog, UnsupportedMrConfig } from './mrconfig.js';
import { verifyArchived, CannotVerify, iso } from './dcap.js';
import { osImageDigest, matchOsImage, verifyAppCompose, matchCompose } from './approval.js';

export const STEPS = ['V1', 'V2', 'V3', 'V4', 'V5', 'V6'];
const [V1, V2, V3, V4, V5, V6] = STEPS.keys();

export const KIND_GATEWAY = 0;
export const KIND_OS_IMAGE = 1;

const pass = (detail) => ({ outcome: 'pass', detail });
const fail = (detail) => ({ outcome: 'fail', detail });
const incomplete = (detail) => ({ outcome: 'incomplete', detail });

/** §6.2: fail if any step failed, pass if every step passed or was skipped. */
export function recordOutcome(steps) {
  let out = 'pass';
  for (const s of steps) {
    if (s.outcome === 'fail') return 'fail';
    if (s.outcome === 'incomplete') out = 'incomplete';
  }
  return out;
}

/** §6.3: attested if any record passed. */
export function certStatus(records) {
  if (records.length === 0) return 'no_record';
  if (records.some((r) => r.outcome === 'pass')) return 'attested';
  if (records.some((r) => r.outcome === 'incomplete')) return 'attestation_incomplete';
  return 'attestation_failed';
}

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

/**
 * V1–V6 for one record. certDir/quoteDir are the digests the record is filed under
 * (live: the served leaf's, and the fetched quote.json's); read(name) reads a bundle
 * file; checkQuote is V2; readAppCompose(hash) the app-compose the stand-in V6 needs.
 */
export async function verifyRecord({ domain, certDir, quoteDir, read, checkQuote, readAppCompose, cfg, live = false }) {
  const r = { certSha256: certDir, quoteSha256: quoteDir, steps: STEPS.map(() => null) };
  const notRun = (from, why) => {
    for (let i = from; i < STEPS.length; i++) if (!r.steps[i]) r.steps[i] = incomplete(`not checked: ${why}`);
  };
  const done = () => {
    r.outcome = recordOutcome(r.steps);
    return r;
  };

  // V1 — evidence on file.
  const certName = `cert-${domain}.pem`;
  const certPem = read(certName);
  const quoteJson = read('quote.json');
  const manifest = read('sha256sum.txt');
  let leaf = null;
  r.steps[V1] = (() => {
    if (!certPem) return fail(`${certName}: not in the record`);
    if (!quoteJson) return fail('quote.json: not in the record');
    const chain = pemCertificates(certPem);
    if (chain.length === 0) return fail(`${certName}: no CERTIFICATE block found`);
    leaf = chain[0];
    try {
      r.notBefore = notBeforeSecs(leaf);
      r.issued = issuanceSecs(leaf);
    } catch (e) {
      leaf = null;
      return fail(`${certName}: ${e.message}`);
    }
    const c = sha256hex(leaf);
    if (c !== certDir) {
      return fail(live ? `the endpoint serves certificate ${certDir}, but its evidence bundle is for ${c}` : `filed under certificate ${certDir} but holds ${c}`);
    }
    const q = sha256hex(quoteJson);
    if (q !== quoteDir) return fail(`filed under quote ${quoteDir} but holds ${q}`);
    if (!manifest) return fail('sha256sum.txt: not in the record');
    return checkBundleFiles(manifest, read, domain, leaf);
  })();

  // V2 — quote authenticity.
  if (!quoteJson) {
    notRun(V2, 'no quote.json');
    return done();
  }
  let raw;
  try {
    raw = decodeQuoteJson(quoteJson);
  } catch (e) {
    r.steps[V2] = fail(e.message);
    notRun(V3, 'the quote does not decode');
    return done();
  }
  if (quoteVersion(raw) !== 4) {
    r.steps[V2] = incomplete('quote version is not 4, the only one this version of the spec defines');
    notRun(V3, 'the quote is not version 4');
    return done();
  }
  r.steps[V2] = leaf ? await checkQuote(raw, quoteJson, r.notBefore, r) : incomplete('no certificate to take the evaluation time from');

  // V3–V6 read the quote body; if V2 did not pass they are computed for the report
  // but cannot make the record pass.
  let td;
  try {
    td = tdReport(raw);
  } catch (e) {
    notRun(V3, e.message);
    return done();
  }
  r.rtmr0 = td.rtmr0.toString('hex');

  // V3 — binding.
  if (!manifest) r.steps[V3] = incomplete('no sha256sum.txt to bind');
  else {
    const err = checkReportData(td.reportData, manifest);
    r.steps[V3] = err ? fail(err) : pass('report_data == SHA-256(sha256sum.txt) ‖ 0×32');
  }

  // V4 — OS image.
  r.steps[V4] = await checkOsImage(td, cfg, r);

  // V5 — event log, needed only by a version-3 mr_config_id.
  r.mrConfigVersion = td.mrConfigId[0];
  let log = null;
  if (r.mrConfigVersion !== 3) {
    r.steps[V5] = { outcome: 'skipped', detail: `mr_config_id version ${r.mrConfigVersion} does not need the event log` };
  } else {
    try {
      log = replayRtmr3(quoteJson, td.rtmr3);
      r.steps[V5] = pass('the event log replays to RTMR3');
      Object.assign(r, bootIdentity(log));
    } catch (e) {
      r.steps[V5] = e instanceof NoEventLog ? incomplete('quote.json carries no event log') : fail(e.message);
    }
  }

  // V6 — code identity.
  const o = r.steps[V5].outcome;
  r.steps[V6] = o === 'fail' || o === 'incomplete' ? incomplete('not checked: the event log did not replay') : await checkCodeIdentity(td, log, readAppCompose, cfg, r);
  return done();
}

function checkBundleFiles(manifestBytes, read, domain, leaf) {
  let entries;
  try {
    entries = parseManifest(manifestBytes);
    checkRequiredNames(entries, domain);
  } catch (e) {
    return fail(e.message);
  }
  for (const [name, digest] of entries) {
    const b = read(name);
    if (!b) return fail(`${name}: not in the bundle`);
    const got = sha256hex(b);
    if (got !== digest) return fail(`${name} has digest ${got}, sha256sum.txt says ${digest}`);
  }
  if (!leafNamesDomain(leaf, domain)) return fail(`the leaf does not name ${domain}`);
  return pass(`${entries.size} file(s) match sha256sum.txt; the leaf names ${domain}`);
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

/** Asks the registry; null when there is none or it does not cover the certificate. */
async function registryDecides(cfg, kind, digest, r) {
  if (!cfg.registry) return null;
  const v = await cfg.registry.check(kind, digest, r.issued ?? null);
  return v.outcome === 'not_covered' ? null : v;
}

function registryStep(what, v) {
  if (v.outcome === 'approved') return pass(`${what} approved: ${v.detail} (${v.source})`);
  if (v.outcome === 'rejected') return fail(`${what} not approved: ${v.detail} (${v.source})`);
  return incomplete(`${what}: the registry could not answer: ${v.detail} (${v.source})`);
}

async function checkOsImage(td, cfg, r) {
  const v = await registryDecides(cfg, KIND_OS_IMAGE, osImageDigest(td), r);
  const regs = `mrtd ${td.mrTd.toString('hex')}, rtmr1 ${td.rtmr1.toString('hex')}, rtmr2 ${td.rtmr2.toString('hex')}`;
  if (v) {
    r.osImageApproval = v;
    return registryStep(`OS image (${regs})`, v);
  }
  const images = cfg.osImages || [];
  if (images.length === 0) return incomplete('no approved OS images to compare against');
  const name = matchOsImage(images, td);
  if (!name) return fail(`MRTD/RTMR1/RTMR2 match no allowlisted OS image (${images.map((i) => i.name).join(', ')}) (${regs})`);
  r.osImage = name;
  return pass(`${name} (stand-in allowlist)`);
}

async function checkCodeIdentity(td, log, readAppCompose, cfg, r) {
  let h;
  try {
    h = composeHashOf(td.mrConfigId, log);
  } catch (e) {
    if (e instanceof UnsupportedMrConfig) return incomplete(e.message);
    throw e;
  }
  r.composeHash = h.toString('hex');
  const v = await registryDecides(cfg, KIND_GATEWAY, h, r);
  if (v) {
    r.composeApproval = v;
    return registryStep(`compose hash ${r.composeHash}`, v);
  }
  // The release list is read only when the stand-in decides (client/evidence LoadReleases).
  if (!cfg.releases && !cfg.releasesError && cfg.loadReleases) {
    try {
      cfg.releases = await cfg.loadReleases();
    } catch (e) {
      cfg.releasesError = e.message;
    }
  }
  if (cfg.releasesError) return incomplete(`compose hash ${r.composeHash}: the release list could not be read: ${cfg.releasesError}`);
  const releases = cfg.releases || [];
  if (releases.length === 0) return incomplete(`compose hash ${r.composeHash}: no releases to compare against`);
  const raw = await readAppCompose(r.composeHash);
  if (!raw) return incomplete(`compose hash ${r.composeHash}: no app-compose on file for it`);
  const ac = verifyAppCompose(raw, h);
  if (ac.noDockerCompose) return fail(`compose hash ${r.composeHash}: its app-compose runs no docker-compose, so it matches no release`);
  if (ac.error) return incomplete(`app-compose/${r.composeHash}.json: ${ac.error}`);
  const label = matchCompose(ac.appCompose.docker_compose_file, releases);
  if (!label) return fail(`compose hash ${r.composeHash} is not a published release (${releases.map((x) => x.label).join(', ')})`);
  r.release = label;
  return pass(`compose hash ${r.composeHash} is release ${label}`);
}
