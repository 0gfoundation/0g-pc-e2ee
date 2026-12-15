// The verify-before-send property, against local TLS servers: a connection whose
// certificate is not attested carries no request byte, and the OpenAI client sees the
// refusal as a connection error. The verifier is stubbed here; the steps it runs are
// covered by vectors.test.js and registry.test.js.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { fetch } from 'undici';
import OpenAI from 'openai';
import { createGatewayDispatcher, GatewayVerifier, GatewayNotAttested } from '../src/gateway/live.js';

// Two self-signed certificates for localhost, made per run (no key is checked in).
const tmp = mkdtempSync(join(tmpdir(), 'pcgv-'));
after(() => rmSync(tmp, { recursive: true, force: true }));
function selfSigned(name) {
  const [key, cert] = [join(tmp, `${name}.key`), join(tmp, `${name}.pem`)];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { cert: readFileSync(cert), key: readFileSync(key) };
}
const certSha = (pem) => createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const GOOD = selfSigned('good');
const BAD = selfSigned('bad');
const ca = [GOOD.cert, BAD.cert];

const COMPLETION = JSON.stringify({
  id: 'x', object: 'chat.completion', created: 0, model: 'm',
  choices: [{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'hi' } }],
});

// A TLS server that records every application byte it receives and answers any
// request with a chat completion.
async function server(creds) {
  const s = tls.createServer(creds, (sock) => {
    sock.on('data', (d) => {
      s.received.push(d);
      if (d.includes('\r\n\r\n')) {
        sock.write(`HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: ${COMPLETION.length}\r\nconnection: close\r\n\r\n${COMPLETION}`);
        sock.end();
      }
    });
    sock.on('error', () => {});
  });
  s.received = [];
  await new Promise((r) => s.listen(0, 'localhost', r));
  after(() => s.close());
  return { s, url: `https://localhost:${s.address().port}` };
}

function stubVerifier(allowed) {
  const calls = [];
  return {
    calls,
    async ensure(domain, sha) {
      calls.push([domain, sha]);
      if (sha !== allowed) throw new GatewayNotAttested(domain, { certSha256: sha, status: 'attestation_failed', steps: [{ outcome: 'fail', detail: 'stub' }] });
      return { status: 'attested' };
    },
  };
}

test('an attested certificate: the request goes through', async () => {
  const { s, url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  const res = await fetch(`${url}/v1/models`, { dispatcher });
  assert.equal(res.status, 200);
  await res.text();
  assert.deepEqual(verifier.calls, [['localhost', certSha(GOOD.cert)]]);
  assert.ok(s.received.length > 0);
  await dispatcher.close();
});

test('a certificate that is not attested: the connection carries no request byte', async () => {
  const { s, url } = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  await assert.rejects(fetch(`${url}/v1/chat/completions`, { dispatcher, method: 'POST', body: 'secret prompt' }), (e) => {
    assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(s.received).length, 0);
  await dispatcher.close();
});

test('a host that is not a configured gateway, or plain http: refused before connecting', async () => {
  const { s, url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['gateway.example'], verifier, ca });
  const cause = (re) => (e) => (assert.match(String(e.cause?.message), re), true);
  await assert.rejects(fetch(`${url}/`, { dispatcher }), cause(/not a configured gateway/));
  const plain = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  await assert.rejects(fetch(`http://localhost:${s.address().port}/`, { dispatcher: plain }), cause(/must be https/));
  assert.equal(verifier.calls.length, 0);
  await Promise.all([dispatcher.close(), plain.close()]);
});

test('the OpenAI client: works through the dispatcher, and reports a refusal as a connection error', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  const client = (url) => new OpenAI({ baseURL: `${url}/v1`, apiKey: 'sk-test', fetch, fetchOptions: { dispatcher }, maxRetries: 0 });

  const ok = await client(good.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(ok.choices[0].message.content, 'hi');

  await assert.rejects(client(bad.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'secret' }] }), (e) => {
    assert.equal(e.constructor.name, 'APIConnectionError');
    assert.ok(e.cause?.cause instanceof GatewayNotAttested || e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await dispatcher.close();
});

test('GatewayVerifier: one check per certificate, shared by concurrent callers, and only attested verdicts cached', async () => {
  const v = new GatewayVerifier({ env: 'staging' });
  let runs = 0;
  let verdict = 'attestation_failed';
  v.verify = async (domain, sha) => {
    runs++;
    await new Promise((r) => setTimeout(r, 10));
    const result = { domain, certSha256: sha, status: verdict, steps: [] };
    if (verdict === 'attested') v.cache.set(`${domain} ${sha}`, { result, until: Date.now() + 60_000 });
    return result;
  };
  await Promise.all([1, 2, 3].map(() => assert.rejects(v.ensure('d', 'aa'), GatewayNotAttested)));
  assert.equal(runs, 1);
  await assert.rejects(v.ensure('d', 'aa'), GatewayNotAttested);
  assert.equal(runs, 2, 'a failed verdict is checked again');
  verdict = 'attested';
  await v.ensure('d', 'aa');
  await v.ensure('d', 'aa');
  assert.equal(runs, 3, 'an attested verdict is reused');
  await v.ensure('d', 'bb').catch(() => {});
  assert.equal(runs, 4, 'another certificate is checked on its own');
});
