#!/usr/bin/env node
//
// provision.cjs — create one CVM through the Phala Cloud API, taking the steps
// `phala deploy` takes, for the one thing phala CLI 1.1.22 cannot do: pin the node.
//
// The API picks a node by its physical name, the NAME column of `phala nodes ls`
// (prod5, usw5), sent as `node`. Since 2026-11 it refuses node_id and teepod_id
// outright: "node_id and teepod_id are not supported for node selection"
// (ERR-01-011). CLI 1.1.22 can send only a numeric node_id, so `phala deploy`
// cannot pin the node. This script makes the same two calls with the same SDK
// (@phala/cloud, pinned in package.json), through its raw client.post so the body
// carries `node` as is:
//
//   1. POST /cvms/provision  the compose, the env KEYS (allowed_envs), the shape,
//                            image and node. Returns the app_id, compose_hash and
//                            the key the env is encrypted to. Creates nothing yet.
//   2. encryptEnvVars        the env VALUES, encrypted here to that key — what the
//                            CLI does; only the CVM can decrypt them.
//   3. POST /cvms            commit: this creates the CVM.
//
// Split into two subcommands so the caller can look at what step 1 produced
// before step 3 creates anything: `prepare` makes the provision call and writes
// the app-compose the platform built (the exact bytes measured into
// compose_hash, what a GATEWAY registry record approves), and `commit` creates
// the CVM from that provision. deploy-side.sh checks the registry in between.
// The app-compose depends only on the compose, the env keys and their order, and
// the platform's pre-launch script and KMS — not on the app_id, the name or the
// node — so a dry run's prepare yields the file a record is made from, and the
// real run's prepare yields the same bytes again.
//
// It always CREATES: there is no update path in it, so it cannot upgrade an
// existing app in place (blue-green.md, "Why blue/green here is a DNS pointer
// flip"). What the CLI would add on its own and this does not: an SSH key found in
// ~/.ssh as DSTACK_AUTHORIZED_KEYS (the CLI does that unless told --no-dev-os,
// which would put an operator's key into the CVM and into allowed_envs).
//
// Usage (deploy-side.sh calls it; PHALA_CLOUD_API_KEY in the environment):
//   node provision.cjs prepare --name N --compose FILE --env-file FILE \
//       --instance-type T --node NODE_NAME [--image IMAGE] \
//       --state STATE.json --app-compose OUT.json
//   node provision.cjs commit --state STATE.json --env-file FILE
// The env file is deploy-side.sh's: KEY='VALUE' per line. prepare reads only its
// keys; commit encrypts its values, and refuses keys other than prepare's.
//
// prepare refuses an app-compose that is not what it asked for (app-compose.cjs):
// another compose, other keys or another order, other settings, another KMS, or a
// pre-launch or init script not in its lists. It prints {"app_id":…,"compose_hash":…,
// "pre_launch_script":{"sha256":…,"version":…},"init_scripts":[…],"key_provider_id":…}; the
// provision creates nothing, and
// one that is never committed is simply left unused. commit prints
// {"success":true,"vm_uuid":…,"name":…,"app_id":…}, the shape `phala deploy
// --json` prints. Errors go to stderr: the API's status and detail, never the
// request, which carries the API key.
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const { checkAppCompose } = require('./app-compose.cjs');

function fail(msg) {
  process.stderr.write(`provision: ${msg}\n`);
  process.exit(1);
}

const SUBCOMMANDS = {
  prepare: {
    known: ['--name', '--compose', '--env-file', '--instance-type', '--node', '--image', '--state', '--app-compose'],
    required: ['name', 'compose', 'env-file', 'instance-type', 'node', 'state', 'app-compose'],
  },
  commit: {
    known: ['--state', '--env-file'],
    required: ['state', 'env-file'],
  },
};

function parseArgs(argv) {
  const sub = SUBCOMMANDS[argv[0]];
  if (!sub) fail(`usage: provision.cjs prepare|commit [flags] (got ${JSON.stringify(argv[0] || '')})`);
  const opts = { command: argv[0] };
  const known = new Set(sub.known);
  for (let i = 1; i < argv.length; i += 2) {
    if (!known.has(argv[i])) fail(`${opts.command}: unknown argument: ${argv[i]}`);
    if (i + 1 >= argv.length) fail(`${argv[i]} needs a value`);
    opts[argv[i].slice(2)] = argv[i + 1];
  }
  for (const k of sub.required) {
    if (!opts[k]) fail(`${opts.command}: --${k} is required`);
  }
  return opts;
}

// deploy-side.sh writes KEY='VALUE' lines, values free of quotes and newlines.
function readEnv(path) {
  const envs = [];
  for (const line of fs.readFileSync(path, 'utf8').split('\n')) {
    if (line === '') continue;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)='(.*)'$/.exec(line);
    if (!m) fail(`${path}: a line is not KEY='VALUE'`);
    envs.push({ key: m[1], value: m[2] });
  }
  return envs;
}

// The node is its physical name (prod5): what `phala nodes ls` shows as NAME. A
// HashID (node_…, teepod_…) or a number is what the API used to take and now
// refuses, so say so here rather than after a round trip.
function nodeName(node) {
  if (/^(node|teepod)_[A-Za-z0-9]+$/.test(node) || /^[0-9]+$/.test(node)) {
    fail(`--node is ${JSON.stringify(node)}, a node id; the API now takes the node's name, such as prod5 (NAME in \`phala nodes ls\`)`);
  }
  if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(node)) fail(`--node must be a node name such as prod5, not ${JSON.stringify(node)}`);
  return node;
}

// The API's own words, without the request (and its X-API-Key header).
function describe(err) {
  const out = { message: err && err.message };
  for (const k of ['status', 'statusText', 'requestId', 'detail']) {
    if (err && err[k] !== undefined) out[k] = err[k];
  }
  return JSON.stringify(out, null, 2);
}

function loadClient() {
  if (!process.env.PHALA_CLOUD_API_KEY) fail('PHALA_CLOUD_API_KEY is not set');
  // Loaded here, not at the top, so a usage error needs no npm install.
  let sdk;
  try {
    sdk = require('@phala/cloud');
  } catch (err) {
    fail(`cannot load @phala/cloud: run \`npm ci\` in ${__dirname} (${err.code || err.message})`);
  }
  return { sdk, client: sdk.createClient({ apiKey: process.env.PHALA_CLOUD_API_KEY }) };
}

// Written 0600 and in one go: a half-written file must not read as a state.
function writeFile(path, data) {
  const tmp = `${path}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, path);
}

async function prepare(opts) {
  const node = nodeName(opts.node);
  const compose = fs.readFileSync(opts.compose, 'utf8');
  const keys = readEnv(opts['env-file']).map((e) => e.key);
  const { client } = loadClient();

  // The body `phala deploy` builds (CLI 1.1.22, without flags beyond ours): the
  // same compose_file defaults, KMS "PHALA", unlisted.
  const body = {
    name: opts.name,
    listed: false,
    instance_type: opts['instance-type'],
    kms: 'PHALA',
    node,
    compose_file: {
      name: '',
      docker_compose_file: compose,
      allowed_envs: keys,
      public_logs: true,
      public_sysinfo: true,
      public_tcbinfo: true,
      secure_time: false,
      // The dstack gateway prepends a PROXY protocol header with the client's
      // address to connections it relays to 443 (dstack-gateway and guest OS
      // 0.5.9+). dstack-ingress requires it (ACCEPT_PROXY_PROTOCOL in
      // docker-compose.yml): without this, every connection is refused. Part of
      // app-compose, so it is measured into compose_hash with the rest.
      //
      // restrict_mode stays false, and is spelled out because @phala/cloud's schema
      // marks it required (dstack itself defaults it to false). True would make the
      // dstack gateway forward ONLY the ports listed here (dstack-types PortPolicy),
      // cutting off the guest agent at <app_id>-8090.<base_domain>, which pcverify
      // falls back to for this CVM's app-compose.
      port_policy: { ports: [{ port: 443, pp: true }], restrict_mode: false },
    },
  };
  if (opts.image) body.image = opts.image;

  let prov;
  try {
    prov = await client.post('/cvms/provision', body);
  } catch (err) {
    fail(`provision refused:\n${describe(err)}`);
  }
  if (!prov || !prov.app_id) {
    // An on-chain KMS answers without an app_id and wants a contract deployed
    // first; this deployment uses Phala's KMS, so that is a misconfiguration.
    fail('provision returned no app_id (an on-chain KMS?); not supported here');
  }
  if (!prov.app_env_encrypt_pubkey) fail('provision returned no env encryption key');
  if (!/^[0-9a-f]{64}$/.test(String(prov.compose_hash || ''))) {
    fail(`provision returned no compose_hash (got ${JSON.stringify(prov.compose_hash)})`);
  }
  // The app-compose the platform built, which the CVM measures: its SHA-256 IS
  // the compose_hash. Checked here rather than trusted, because it is the file a
  // registry record is made from.
  if (typeof prov.compose_file !== 'string') fail('provision returned no app-compose (compose_file)');
  const digest = crypto.createHash('sha256').update(prov.compose_file, 'utf8').digest('hex');
  if (digest !== prov.compose_hash) {
    fail(`the app-compose provision returned hashes to ${digest}, not its compose_hash ${prov.compose_hash}`);
  }
  // And that only says the answer agrees with itself: the file and the hash come
  // from the same response. What it holds is checked too (app-compose.cjs): our
  // compose, our keys in our order, the settings above, Phala's KMS, and
  // platform scripts someone has read.
  let checked;
  try {
    checked = checkAppCompose(prov.compose_file, { compose, keys });
  } catch (err) {
    // Kept for whoever has to read it (a new pre-launch script, say), never under
    // the name the caller takes a record or a deploy from.
    writeFile(`${opts['app-compose']}.refused`, prov.compose_file);
    fail(`${err.message}\nIt is in ${opts['app-compose']}.refused; nothing was created.`);
  }

  writeFile(opts['app-compose'], prov.compose_file);
  writeFile(opts.state, `${JSON.stringify({
    app_id: prov.app_id,
    compose_hash: prov.compose_hash,
    app_env_encrypt_pubkey: prov.app_env_encrypt_pubkey,
    name: opts.name,
    env_keys: keys,
  }, null, 2)}\n`);
  process.stdout.write(`${JSON.stringify({
    app_id: prov.app_id,
    compose_hash: prov.compose_hash,
    pre_launch_script: checked.pre_launch_script,
    init_scripts: checked.init_scripts,
    key_provider_id: checked.key_provider_id,
  }, null, 2)}\n`);
}

async function commit(opts) {
  let state;
  try {
    state = JSON.parse(fs.readFileSync(opts.state, 'utf8'));
  } catch (err) {
    fail(`${opts.state}: not a prepare state (${err.message})`);
  }
  for (const k of ['app_id', 'compose_hash', 'app_env_encrypt_pubkey', 'name']) {
    if (typeof state[k] !== 'string' || !state[k]) fail(`${opts.state}: no ${k}`);
  }
  if (!Array.isArray(state.env_keys)) fail(`${opts.state}: no env_keys`);
  const envs = readEnv(opts['env-file']);
  // The CVM decrypts only the keys measured into its app-compose (allowed_envs);
  // a value under any other key would be dropped without a word.
  const keys = envs.map((e) => e.key);
  if (JSON.stringify(keys) !== JSON.stringify(state.env_keys)) {
    fail(`${opts['env-file']} sets ${keys.join(',')}, but the provision was prepared for ${state.env_keys.join(',')}`);
  }
  const { sdk, client } = loadClient();
  const encrypted = await sdk.encryptEnvVars(envs, state.app_env_encrypt_pubkey);

  let cvm;
  try {
    cvm = await client.post('/cvms', {
      app_id: state.app_id,
      encrypted_env: encrypted,
      compose_hash: state.compose_hash,
    });
  } catch (err) {
    fail(`commit refused (app_id ${state.app_id}):\n${describe(err)}`);
  }

  process.stdout.write(`${JSON.stringify({
    success: true,
    vm_uuid: cvm && cvm.vm_uuid,
    name: (cvm && cvm.name) || state.name,
    app_id: (cvm && cvm.app_id) || state.app_id,
  }, null, 2)}\n`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.command === 'prepare') await prepare(opts);
  else await commit(opts);
}

main().catch((err) => fail(describe(err)));
