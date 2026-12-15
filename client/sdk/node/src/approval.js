// What counts as approved (protocol/GATEWAY-EVIDENCE.md §8), for V4 and V6: the
// stand-in (published releases, the OS image allowlist) and its helpers. The registry
// is in registry.js.

import { createHash } from 'node:crypto';

/** The registry digest of an OS image: SHA-256(MRTD ‖ RTMR1 ‖ RTMR2). */
export function osImageDigest({ mrTd, rtmr1, rtmr2 }) {
  return createHash('sha256').update(mrTd).update(rtmr1).update(rtmr2).digest();
}

/**
 * The stand-in V4: the name of the allowlisted image whose MRTD/RTMR1/RTMR2 equal the
 * quote's, or null. images: [{ name, mrtd, rtmr1, rtmr2 }] (hex).
 */
export function matchOsImage(images, { mrTd, rtmr1, rtmr2 }) {
  const observed = [mrTd, rtmr1, rtmr2].map((b) => Buffer.from(b).toString('hex'));
  if (observed.every((h) => /^0*$/.test(h))) return null;
  for (const im of images) {
    if ([im.mrtd, im.rtmr1, im.rtmr2].every((h, i) => String(h).toLowerCase() === observed[i])) return im.name;
  }
  return null;
}

/** An app-compose.json checked against the compose hash the quote binds. */
export function verifyAppCompose(raw, composeHash) {
  const got = createHash('sha256').update(raw).digest();
  if (!got.equals(Buffer.from(composeHash))) {
    return { error: `app-compose digest ${got.toString('hex')} does not match the compose_hash ${Buffer.from(composeHash).toString('hex')}` };
  }
  let ac;
  try {
    ac = JSON.parse(Buffer.from(raw).toString('utf8'));
  } catch (e) {
    return { error: `app-compose is not valid JSON: ${e.message}` };
  }
  if (typeof ac.docker_compose_file !== 'string' || ac.docker_compose_file.trim() === '') return { noDockerCompose: true };
  return { appCompose: ac };
}

const lines = (s) => {
  const l = String(s).replaceAll('\r\n', '\n').split('\n');
  if (l.length > 0 && l[l.length - 1] === '') l.pop();
  return l;
};

/**
 * The stand-in V6: the label of the release whose docker-compose.release.yml equals the
 * deployed docker_compose_file line for line, or null. releases: [{ label, content }].
 */
export function matchCompose(dockerComposeFile, releases) {
  const g = lines(dockerComposeFile);
  for (const r of releases) {
    const w = lines(Buffer.isBuffer(r.content) ? r.content.toString('utf8') : r.content);
    if (g.length === w.length && g.every((x, i) => x === w[i])) return r.label;
  }
  return null;
}
