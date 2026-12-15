#!/usr/bin/env node
// pc-gateway-verify <domain> [--env staging|mainnet] [--rpc-url URL] [--json]
// Checks the certificate <domain> serves now, as the dispatcher would before sending.
// Exit status: 0 attested, 1 not attested, 2 usage.

import { GatewayVerifier, STEPS } from '../src/index.js';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args.splice(i, 2)[1] : undefined;
};
const env = opt('--env');
const rpcUrl = opt('--rpc-url');
const json = args.includes('--json') && args.splice(args.indexOf('--json'), 1);
if (args.length !== 1) {
  console.error('usage: pc-gateway-verify <domain> [--env staging|mainnet] [--rpc-url URL] [--json]');
  process.exit(2);
}
const domain = args[0];
const v = new GatewayVerifier({ env, rpcUrl });
let r;
try {
  r = await v.ensure(domain);
} catch (e) {
  r = e.result ?? { domain, status: 'attestation_incomplete', error: e.message, steps: [] };
}
if (json) {
  console.log(JSON.stringify(r, (k, val) => (Buffer.isBuffer(val) ? val.toString('hex') : val), 2));
} else {
  console.log(`${domain}  certificate ${r.certSha256 ?? '?'}`);
  (r.steps || []).forEach((s, i) => s && console.log(`  ${STEPS[i]}  ${s.outcome.padEnd(10)} ${s.detail}`));
  if (r.error) console.log(`  error: ${r.error}`);
  for (const [k, label] of [['composeHash', 'compose hash'], ['release', 'release'], ['osImage', 'OS image'], ['appId', 'app id'], ['instanceId', 'instance id']]) {
    if (r[k]) console.log(`  ${label.padEnd(13)} ${r[k]}`);
  }
  console.log(`${r.status.toUpperCase()}`);
}
process.exit(r.status === 'attested' ? 0 : 1);
