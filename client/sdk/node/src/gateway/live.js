// Verify-before-send: a TLS connection to a 0G Private Computer gateway is used only
// once the certificate it presents is shown, from the gateway's own evidence, to have
// been obtained inside an attested CVM running an approved OS image and an approved
// compose (protocol/GATEWAY-EVIDENCE.md V1–V6, with collateral fetched now).
//
// Why this is enough: the certificate's private key was generated inside the CVM and
// never leaves it (dstack-ingress), and the quote binds the bundle that names this
// certificate. A connection that completes a TLS handshake with that certificate
// therefore ends inside that CVM — whatever DNS, the CDN or the network did.
//
// Runtime: dstack (on Phala Cloud today; on GCP the same code applies, with that
// image's OS_IMAGE record). Other runtimes (tapp) need their own evidence adapter.

import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { Agent, buildConnector, request } from 'undici';
import { verifyRecord } from './record.js';
import { sha256hex, pemCertificates } from '../attest/x509.js';
import { fetchCollateral, verifyQuote, CannotVerify, iso } from '../attest/dcap.js';
import { Registry } from '../attest/registry.js';
import { DOMAIN_ENVIRONMENTS } from './domains.js';
import { fetchReleases } from './releases.js';
import { parseManifest } from '../dstack/evidence.js';
import { OS_IMAGES } from '../dstack/osimages.js';

const MAX_FILE = 1 << 20;
const EVIDENCE = '/evidences/';
const APP_COMPOSE = '/v1/gateway/app-compose';

export class GatewayNotAttested extends Error {
  constructor(domain, result) {
    const bad = (result.steps || []).map((s, i) => [i, s]).filter(([, s]) => s && s.outcome !== 'pass' && s.outcome !== 'skipped');
    const why = bad.map(([i, s]) => `V${i + 1} ${s.outcome}: ${s.detail}`).join('; ') || result.error || 'unknown';
    super(`${domain}: the certificate it serves (${result.certSha256 || '?'}) is not attested (${result.status}): ${why}`);
    this.result = result;
  }
}

/** The leaf a TLS handshake presents, after Node's own WebPKI and hostname checks. */
function handshake(domain, { port = 443, timeoutMs, ca }) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: domain, port, servername: domain, ca, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
    s.setTimeout(timeoutMs, () => s.destroy(new Error(`TLS handshake with ${domain} timed out`)));
    s.once('secureConnect', () => {
      const leaf = s.getPeerCertificate(false)?.raw;
      s.end();
      leaf ? resolve(Buffer.from(leaf)) : reject(new Error(`${domain} presented no certificate`));
    });
    s.once('error', reject);
  });
}

/**
 * An undici dispatcher whose every connection must present the certificate whose
 * SHA-256 is certSha256. A deployment can be several CVMs behind one name, each with
 * its own certificate, so a connection that lands on another is closed and retried.
 */
function pinnedAgent(certSha256, { ca, tries = 6 }) {
  const base = buildConnector({ ca, rejectUnauthorized: true, maxCachedSessions: 0 });
  return new Agent({
    connect(opts, cb) {
      if (opts.protocol !== 'https:') return cb(new Error('only https'));
      let left = tries;
      const attempt = () =>
        base(opts, (err, socket) => {
          if (err) return cb(err);
          const got = sha256hex(socket.getPeerCertificate(false).raw);
          if (got === certSha256) return cb(null, socket);
          socket.destroy();
          if (--left > 0) return attempt();
          cb(new Error(`could not reach the replica serving certificate ${certSha256} (last: ${got})`));
        });
      attempt();
    },
  });
}

async function get(dispatcher, url, signal) {
  const res = await request(url, { dispatcher, signal, headers: { accept: '*/*' } });
  if (res.statusCode !== 200) {
    await res.body.dump();
    const e = new Error(`GET ${new URL(url).pathname} returned ${res.statusCode}`);
    e.status = res.statusCode;
    throw e;
  }
  const chunks = [];
  let n = 0;
  for await (const c of res.body) {
    n += c.length;
    if (n > MAX_FILE) throw new Error(`GET ${new URL(url).pathname}: larger than ${MAX_FILE} bytes`);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

/**
 * Verifies gateways and remembers the verdict per certificate.
 *
 * options:
 *   env          'staging' | 'mainnet' (default: from the domain, for the pinned domains)
 *   rpcUrl       JSON-RPC endpoint for the registry's chain (default: the public one)
 *   pccsUrl      PCCS for collateral (default: Intel PCS)
 *   osImages     the stand-in's OS images (default: src/pins/osimages.json)
 *   releases     the stand-in's approved composes [{label, content}] (default: fetched
 *                from GitHub when first needed; only where the registry does not decide)
 *   ttlMs        how long an attested verdict is reused (default 10 min; never past
 *                the certificate's notAfter). A failed verdict is not cached.
 *   ca           extra trust roots for the WebPKI check (default: Node's)
 */
export class GatewayVerifier {
  constructor(options = {}) {
    this.o = { ttlMs: 10 * 60_000, timeoutMs: 30_000, ...options };
    this.cache = new Map(); // `${domain} ${certSha256}` -> { result, until }
    this.inflight = new Map();
  }

  #env(domain) {
    const known = DOMAIN_ENVIRONMENTS[domain];
    const env = this.o.env ?? known;
    if (!env) throw new Error(`no registry environment is known for ${domain}: pass env`);
    if (known && env !== known) throw new Error(`${domain} belongs to the ${known} registry, not ${env}`);
    if (!known && env === 'mainnet') throw new Error('only router-api.0g.ai is judged by the mainnet registry');
    return env;
  }

  /** The cached verdict for this certificate, if still fresh. */
  cached(domain, certSha256) {
    const c = this.cache.get(`${domain} ${certSha256}`);
    return c && Date.now() < c.until ? c.result : null;
  }

  /**
   * Verifies the certificate with SHA-256 certSha256 that domain serves (or, without
   * one, whichever it serves now). Throws GatewayNotAttested unless it is attested.
   */
  async ensure(domain, certSha256) {
    if (!certSha256) certSha256 = sha256hex(await handshake(domain, this.o));
    const hit = this.cached(domain, certSha256);
    if (hit) return hit;
    const key = `${domain} ${certSha256}`;
    if (!this.inflight.has(key)) {
      this.inflight.set(key, this.verify(domain, certSha256).finally(() => this.inflight.delete(key)));
    }
    const result = await this.inflight.get(key);
    if (result.status !== 'attested') throw new GatewayNotAttested(domain, result);
    return result;
  }

  /** One full check of the certificate certSha256 that domain serves. Never throws for a finding. */
  async verify(domain, certSha256) {
    const signal = AbortSignal.timeout(this.o.timeoutMs);
    const agent = pinnedAgent(certSha256, this.o);
    const base = `https://${domain}`;
    const files = new Map();
    const result = { domain, certSha256, checkedAt: Math.floor(Date.now() / 1000) };
    try {
      // The bundle, over connections that present exactly this certificate.
      try {
        const manifest = await get(agent, `${base}${EVIDENCE}sha256sum.txt`, signal);
        files.set('sha256sum.txt', manifest);
        for (const name of parseManifest(manifest).keys()) {
          files.set(name, await get(agent, `${base}${EVIDENCE}${encodeURIComponent(name)}`, signal));
        }
        files.set('quote.json', await get(agent, `${base}${EVIDENCE}quote.json`, signal));
      } catch (e) {
        return { ...result, status: 'attestation_incomplete', error: `evidence: ${e.message}`, steps: [] };
      }

      const env = this.#env(domain);
      const cfg = {
        registry: new Registry(env, { rpcUrl: this.o.rpcUrl }),
        osImages: this.o.osImages ?? OS_IMAGES,
        releases: this.o.releases,
        // Fetched once per verifier, and only when the stand-in decides V6.
        loadReleases: () => (this.releases ??= fetchReleases({ timeoutMs: this.o.timeoutMs }).catch((e) => {
          this.releases = undefined;
          throw e;
        })),
      };
      const r = await verifyRecord({
        domain,
        certDir: certSha256,
        quoteDir: sha256hex(files.get('quote.json')),
        live: true,
        read: (name) => files.get(name) ?? null,
        checkQuote: (raw) => this.#checkQuoteNow(raw),
        // Only the stand-in reads the app-compose; the registry decides by the hash alone.
        readAppCompose: () => get(agent, `${base}${APP_COMPOSE}`, signal).catch(() => null),
        cfg,
      });

      const status = r.outcome === 'pass' ? 'attested' : r.outcome === 'fail' ? 'attestation_failed' : 'attestation_incomplete';
      const out = { ...result, ...r, status };
      if (status === 'attested') {
        const leaf = pemCertificates(files.get(`cert-${domain}.pem`))[0];
        const notAfter = Date.parse(new X509Certificate(leaf).validTo);
        this.cache.set(`${domain} ${certSha256}`, { result: out, until: Math.min(Date.now() + this.o.ttlMs, notAfter) });
      }
      return out;
    } finally {
      agent.close().catch(() => {});
    }
  }

  // V2, live: DCAP with collateral as Intel serves it now, at now. This is also the
  // revocation check (§6.2): a PCK certificate revoked since fails here.
  async #checkQuoteNow(raw) {
    let collateral;
    try {
      collateral = await fetchCollateral(raw, { pccsUrl: this.o.pccsUrl, signal: AbortSignal.timeout(this.o.timeoutMs) });
    } catch (e) {
      return { outcome: 'incomplete', detail: `current collateral could not be fetched: ${e.message}` };
    }
    const now = Math.floor(Date.now() / 1000);
    try {
      const v = verifyQuote(raw, collateral, now);
      return { outcome: 'pass', detail: `DCAP verified with current collateral at ${iso(now)} (${v.status})` };
    } catch (e) {
      return e instanceof CannotVerify ? { outcome: 'incomplete', detail: e.message } : { outcome: 'fail', detail: e.message };
    }
  }
}

/**
 * An undici dispatcher for talking to gateways: every new connection is held until
 * the certificate it presents is attested (GatewayVerifier.ensure), and closed with a
 * GatewayNotAttested error otherwise. Hosts not in `domains` are refused.
 */
export function createGatewayDispatcher({ domains, verifier = new GatewayVerifier(), ca, ...agentOptions } = {}) {
  const allowed = new Set(domains);
  if (allowed.size === 0) throw new Error('createGatewayDispatcher: name the gateway domains');
  const base = buildConnector({ ca, rejectUnauthorized: true, maxCachedSessions: 0 });
  return new Agent({
    ...agentOptions,
    connect(opts, cb) {
      if (opts.protocol !== 'https:') return cb(new Error('gateway connections must be https'));
      if (!allowed.has(opts.hostname)) return cb(new Error(`${opts.hostname} is not a configured gateway`));
      base(opts, (err, socket) => {
        if (err) return cb(err);
        const certSha256 = sha256hex(socket.getPeerCertificate(false).raw);
        verifier.ensure(opts.hostname, certSha256).then(
          () => cb(null, socket),
          (e) => {
            socket.destroy();
            cb(e);
          },
        );
      });
    },
  });
}

