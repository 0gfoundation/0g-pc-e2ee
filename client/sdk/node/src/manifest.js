// The evidence manifest, sha256sum.txt (protocol/GATEWAY-EVIDENCE.md §3.2), parsed
// exactly as the spec says, and rejected on any deviation: until the binding (V3)
// holds, every byte of the bundle is untrusted input.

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
