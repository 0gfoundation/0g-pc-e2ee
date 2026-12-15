// app-compose.json, the document dstack's compose hash is the SHA-256 of, and the
// §8 stand-in's comparison of its docker_compose_file with a published release.

import { createHash } from 'node:crypto';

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
