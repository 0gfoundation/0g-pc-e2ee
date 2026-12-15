// The §8 stand-in's list of approved compose files: every published release of
// 0gfoundation/0g-pc-e2ee that carries docker-compose.release.yml (client/release).
// Only consulted where the registry does not decide (mainnet, until it has a registry).

export const DEFAULT_REPO = '0gfoundation/0g-pc-e2ee';
export const DEFAULT_ASSET = 'docker-compose.release.yml';
const MAX_ASSET_BYTES = 1 << 20;

// GitHub allows 60 unauthenticated API calls an hour per IP; behind a shared egress
// that runs out. token (default: $GITHUB_TOKEN) raises it; any read-only token will do.
export async function fetchReleases({ repo = DEFAULT_REPO, asset = DEFAULT_ASSET, fetchImpl = globalThis.fetch, timeoutMs = 30000, token = process.env.GITHUB_TOKEN } = {}) {
  const signal = AbortSignal.timeout(timeoutMs);
  const out = [];
  for (let page = 1; ; page++) {
    const res = await fetchImpl(`https://api.github.com/repos/${repo}/releases?per_page=100&page=${page}`, {
      headers: { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      signal,
    });
    if (!res.ok) throw new Error(`GitHub releases of ${repo}: HTTP ${res.status}`);
    const list = await res.json();
    for (const rel of list) {
      if (rel.draft || rel.prerelease) continue;
      const a = (rel.assets || []).find((x) => x.name === asset);
      if (!a) continue;
      const r = await fetchImpl(a.browser_download_url, { signal });
      if (!r.ok) throw new Error(`${rel.tag_name}/${asset}: HTTP ${r.status}`);
      const body = Buffer.from(await r.arrayBuffer());
      if (body.length > MAX_ASSET_BYTES) throw new Error(`${rel.tag_name}/${asset} is larger than ${MAX_ASSET_BYTES} bytes`);
      out.push({ label: rel.tag_name, content: body });
    }
    if (list.length < 100) break;
  }
  if (out.length === 0) throw new Error(`no release of ${repo} carries ${asset}`);
  return out;
}
