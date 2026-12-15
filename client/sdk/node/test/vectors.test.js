// Runs protocol/testdata/gateway-evidence (GATEWAY-EVIDENCE.md §9) through the Node
// verifier, offline, with the real DCAP verifier and each record's own collateral —
// the same vectors client/evidence's TestGatewayEvidenceVectors runs.
//
// ONE DEVIATION, test-only: the Sigstore timestamp (§5.4) is not cryptographically
// verified here. unverifiedTimestamp below accepts a bundle whose messageDigest is
// SHA-256(quote.json) and reads its integratedTime. That exercises every rule this
// prototype implements around timestamps (which file counts, which is earliest, a
// timestamp over another quote not counting), not the Sigstore chain itself. The
// live check does not use timestamps: it evaluates the quote against collateral
// fetched now.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { verifyArchivedCert } from '../src/gateway/archive.js';
import { STEPS } from '../src/gateway/record.js';
import { MapStore } from '../src/gateway/store.js';
import { iso } from '../src/attest/dcap.js';

const VECTORS = join(dirname(fileURLToPath(import.meta.url)), '../../../../protocol/testdata/gateway-evidence');

function content(v) {
  if (v.startsWith('sha256:')) {
    const h = v.slice(7);
    const b = readFileSync(join(VECTORS, 'blobs', h));
    assert.equal(createHash('sha256').update(b).digest('hex'), h, `blob ${h} does not hash to its name`);
    return b;
  }
  return Buffer.from(v, 'base64');
}

export function unverifiedTimestamp(digest, bundle) {
  const b = JSON.parse(bundle.toString('utf8'));
  const md = b?.messageSignature?.messageDigest;
  if (md?.algorithm !== 'SHA2_256' || !Buffer.from(md.digest, 'base64').equals(digest)) {
    throw new Error('the bundle is not over this quote.json');
  }
  const t = Number(b.verificationMaterial?.tlogEntries?.[0]?.integratedTime);
  if (!Number.isFinite(t)) throw new Error('no integratedTime');
  return { time: t, signer: 'UNVERIFIED (test stub)' };
}

export function vectorInput(v) {
  const files = new Map();
  for (const r of v.records || []) {
    for (const [p, val] of Object.entries(r.files)) files.set(`${r.dir.cert_sha256}/${r.dir.quote_sha256}/${p}`, content(val));
  }
  for (const [h, val] of Object.entries(v.app_compose || {})) files.set(`app-compose/${h}.json`, content(val));
  const cfg = {
    verifyTimestamp: unverifiedTimestamp,
    releases: v.approval.releases.map((r) => ({ label: r.tag, content: content(r.docker_compose_release_yml) })),
    osImages: v.approval.os_images,
  };
  return { store: new MapStore(files), cfg };
}

for (const f of readdirSync(VECTORS).filter((n) => n.endsWith('.json')).sort()) {
  const v = JSON.parse(readFileSync(join(VECTORS, f), 'utf8'));
  test(v.name, { skip: v.online && 'online vector' }, async () => {
    const { store, cfg } = vectorInput(v);
    const res = await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg);
    const detail = res.records.map((r) => r.steps.map((s, i) => `${STEPS[i]} ${s.outcome}: ${s.detail}`).join('\n')).join('\n--\n');
    assert.equal(res.status, v.expect.status, detail);
    const wantRecords = v.expect.records || [];
    assert.equal(res.records.length, wantRecords.length);
    wantRecords.forEach((want, i) => {
      const dir = v.records[i].dir;
      const got = res.records.find((r) => r.certSha256 === dir.cert_sha256 && r.quoteSha256 === dir.quote_sha256);
      assert.ok(got, `record ${i} not verified`);
      assert.equal(got.outcome, want.outcome, detail);
      STEPS.forEach((name, k) => assert.equal(got.steps[k].outcome, want.steps[name], `record ${i} ${name}: ${got.steps[k].detail}`));
      const check = (field, g, w) => w && assert.equal(g, w, `record ${i} ${field}`);
      check('compose_hash', got.composeHash, want.compose_hash);
      check('release', got.release, want.release);
      check('os_image', got.osImage, want.os_image);
      if (want.dcap_time) check('dcap_time', iso(got.dcapTime), want.dcap_time);
      if (want.timestamp) check('timestamp', iso(got.timestamp), want.timestamp);
      if (want.mr_config_version) assert.equal(got.mrConfigVersion, want.mr_config_version);
    });
  });
}

// client/evidence TestArchiveNamesTheCVM: the CVM's identity, from the replayed log.
for (const [vector, appId, instanceId] of [
  ['positive-staging-side-b.json', '62bf10ab42d908e263d7b291927932ac02813908', 'c5dbd4a35b636065944983b73b93de6b175409ea'],
  ['positive-staging-side-c.json', 'fd91232bc71f507da914e8fce70b9c7e3d291cd0', '6eda4d855e1d9e299d714ce0f02a70509b5fa7b4'],
  ['v5-event-log-edited.json', undefined, undefined],
]) {
  test(`names the CVM: ${vector}`, async () => {
    const v = JSON.parse(readFileSync(join(VECTORS, vector), 'utf8'));
    const { store, cfg } = vectorInput(v);
    const r = (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records[0];
    assert.equal(r.appId, appId);
    assert.equal(r.instanceId, instanceId);
  });
}
