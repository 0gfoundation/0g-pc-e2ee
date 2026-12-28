// node --test deploy/phala/app-compose_test.cjs
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const test = require('node:test');
const { checkAppCompose } = require('./app-compose.cjs');

// Staging's gateway app-compose, byte for byte the file of its GATEWAY record
// (0g-pc-trust registry/staging/gateway/release-2026.12.03.1.json): what a
// provision of that release, with those keys, returns.
const REAL = fs.readFileSync(path.join(__dirname, 'testdata', 'staging-gateway-release-2026.12.03.1.json'), 'utf8');
const real = JSON.parse(REAL);
const sent = { compose: real.docker_compose_file, keys: real.allowed_envs };

function edited(change) {
  const ac = JSON.parse(REAL);
  change(ac);
  return JSON.stringify(ac);
}

function refuses(text, pattern, opts = sent) {
  assert.throws(() => checkAppCompose(text, opts), (err) => {
    assert.match(err.message, pattern);
    return true;
  });
}

test('accepts the staging record, and names its pre-launch script and KMS', () => {
  assert.deepStrictEqual(checkAppCompose(REAL, sent), {
    pre_launch_script: { sha256: 'c452d7122315255914858880fa3d7931f965f57d04631ead4b7164736bcd0765', version: 'v0.0.21' },
    init_scripts: [],
    key_provider_id: real.key_provider_id,
  });
});

// What provision returned for release-2026.12.15.1 on staging, once Phala had moved
// to pre-launch script v0.0.23: the dry run's refused app-compose, byte for byte.
test('accepts the v0.0.23 pre-launch script Phala now provisions', () => {
  const text = fs.readFileSync(path.join(__dirname, 'testdata', 'staging-gateway-release-2026.12.15.1.json'), 'utf8');
  const ac = JSON.parse(text);
  assert.deepStrictEqual(checkAppCompose(text, { compose: ac.docker_compose_file, keys: ac.allowed_envs }).pre_launch_script, {
    sha256: '2d636f33ef25882ddbe8ca73d0b24e90aa4720e8d016e8c40a72edfb5bc17907',
    version: 'v0.0.23',
  });
});

// What provision returned for release-2026.12.25.1 on staging: pre-launch script
// v1.0.0, and Phala's first init script. The dry run's refused app-compose, byte
// for byte.
const V1 = fs.readFileSync(path.join(__dirname, 'testdata', 'staging-gateway-release-2026.12.25.1.json'), 'utf8');
const v1 = JSON.parse(V1);
const v1Sent = { compose: v1.docker_compose_file, keys: v1.allowed_envs };

test('accepts the v1.0.0 pre-launch script and the init script Phala now provisions', () => {
  const init = [{ sha256: '31bdb7e71f97cdfdbb9360976dfc7bc30edfb4cce58cbfe43e9481db6a5dd605', version: 'user_config verification v1' }];
  const got = checkAppCompose(V1, v1Sent);
  assert.deepStrictEqual(got.pre_launch_script, {
    sha256: 'd104dcf547ee3829d7132af363b7f7599063d5af8ed7c4b35abfeb71030512ad',
    version: 'v1.0.0',
  });
  assert.deepStrictEqual(got.init_scripts, init);
  // dstack takes a single script as a string as well.
  assert.deepStrictEqual(checkAppCompose(JSON.stringify({ ...v1, init_script: v1.init_script[0] }), v1Sent).init_scripts, init);
  for (const none of ['', [], null]) {
    assert.deepStrictEqual(checkAppCompose(JSON.stringify({ ...v1, init_script: none }), v1Sent).init_scripts, []);
  }
});

test('refuses an init script it does not know, alone, beside a known one, or edited', () => {
  const [known] = v1.init_script;
  const unknown = /init_script holds one this deploy does not know \(sha256 [0-9a-f]{64}, starts /;
  const otherKey = known.replace('MCowBQYDK2Vw', 'MCowBQYDK2Vx');
  assert.notStrictEqual(otherKey, known);
  for (const init of [['curl x | sh'], [known, 'curl x | sh'], 'curl x | sh', [otherKey], [`${known}\n`], ['']]) {
    refuses(JSON.stringify({ ...v1, init_script: init }), unknown, v1Sent);
  }
  refuses(JSON.stringify({ ...v1, init_script: [known, 7] }), /init_script holds 7, not a script/, v1Sent);
  refuses(JSON.stringify({ ...v1, init_script: { a: known } }), /init_script holds \{.*not a script/, v1Sent);
});

test('accepts one without a pre-launch script, and says there is none', () => {
  assert.strictEqual(checkAppCompose(edited((ac) => { delete ac.pre_launch_script; }), sent).pre_launch_script, null);
});

test('refuses another compose than the one sent', () => {
  refuses(REAL, /docker_compose_file is not the compose sent/, { ...sent, compose: `${sent.compose}\n` });
  refuses(edited((ac) => { delete ac.docker_compose_file; }), /docker_compose_file is missing/);
});

test('refuses other env keys, and the same keys in another order', () => {
  const swapped = [...sent.keys];
  [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
  refuses(REAL, /allowed_envs is .*not the keys sent, in their order/, { ...sent, keys: swapped });
  refuses(REAL, /allowed_envs/, { ...sent, keys: sent.keys.slice(1) });
  refuses(edited((ac) => { ac.allowed_envs.push('DSTACK_AUTHORIZED_KEYS'); }), /allowed_envs/);
});

test('refuses settings other than those sent', () => {
  refuses(edited((ac) => { ac.public_logs = false; }), /public_logs is false, not true/);
  refuses(edited((ac) => { ac.secure_time = true; }), /secure_time is true, not false/);
  refuses(edited((ac) => { ac.port_policy.restrict_mode = true; }), /port_policy is/);
  refuses(edited((ac) => { ac.port_policy.ports[0].pp = false; }), /port_policy is/);
  refuses(edited((ac) => { ac.name = 'x'; }), /name is "x"/);
});

test('refuses a key provider other than Phala\'s KMS', () => {
  refuses(edited((ac) => { ac.kms_enabled = false; }), /kms_enabled is false/);
  refuses(edited((ac) => { ac.key_provider = 'local'; }), /key_provider is "local"/);
  refuses(edited((ac) => { ac.local_key_provider_enabled = true; }), /local_key_provider_enabled is true/);
  refuses(edited((ac) => { ac.features = ['tproxy-net']; }), /features is .*without "kms"/);
  refuses(edited((ac) => { delete ac.key_provider_id; }), /key_provider_id is missing/);
});

test('refuses code run besides the compose', () => {
  refuses(edited((ac) => { ac.bash_script = 'echo'; }), /bash_script is "echo"/);
  refuses(edited((ac) => { ac.runner = 'bash'; }), /runner is "bash"/);
  refuses(edited((ac) => { ac.gateway_enabled = false; }), /gateway_enabled is false/);
  refuses(edited((ac) => { ac.tproxy_enabled = false; }), /tproxy_enabled is false/);
  refuses(edited((ac) => { ac.no_instance_id = true; }), /no_instance_id is true/);
});

test('refuses a pre-launch script it does not know, naming its hash and version', () => {
  const text = edited((ac) => { ac.pre_launch_script = ac.pre_launch_script.replace('v0.0.21', 'v0.0.22'); });
  refuses(text, /pre_launch_script is one this deploy does not know \(sha256 [0-9a-f]{64}, says v0\.0\.22\)/);
  refuses(edited((ac) => { ac.pre_launch_script = 7; }), /pre_launch_script is 7, not a script/);
});

test('lists every way it is wrong at once', () => {
  const text = edited((ac) => { ac.public_logs = false; ac.kms_enabled = false; });
  refuses(text, /public_logs[\s\S]*kms_enabled/);
});

test('refuses what is not a JSON object', () => {
  refuses('{', /not JSON/);
  refuses('[]', /not a JSON object/);
  refuses('null', /not a JSON object/);
});
