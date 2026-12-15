// app-compose.cjs — what provision.cjs prepare accepts as the app-compose Phala
// Cloud built for a CVM: the file a GATEWAY registry record is made from.
//
// The provision call answers with the app-compose (compose_file) and its hash
// (compose_hash). That the one hashes to the other says only that the answer
// agrees with itself; both come from the same response. What makes the file fit
// to become a record is its CONTENT: our compose, our env keys in our order, the
// settings we asked for, Phala's KMS, and a pre-launch script someone has read.
// checkAppCompose says which of those does not hold, so prepare refuses before
// the file can reach a record, a deploy or a reviewer who would have to spot it.
'use strict';

const crypto = require('crypto');
const { isDeepStrictEqual } = require('util');

// The platform pre-launch scripts this deploy accepts, by the SHA-256 of the
// script's exact text (the app-compose's pre_launch_script string, UTF-8). The
// CVM runs it as root before the compose starts, so it is as much the gateway's
// code as the compose is, and it is Phala's to change: provision fills it in, it
// is not something we send. A new one is refused until it is added here, in a
// pull request whose reviewer has read it. To read the one a provision returned:
//   jq -j .pre_launch_script app-compose.json            # the script
//   jq -j .pre_launch_script app-compose.json | sha256sum
// (the dry run's artifact app-compose-<target> is that file). Diff it against the
// script of the last version listed here, from the staging registry record that
// carries it (0g-pc-trust registry/<env>/gateway/).
const KNOWN_PRE_LAUNCH_SCRIPTS = {
  'c452d7122315255914858880fa3d7931f965f57d04631ead4b7164736bcd0765': 'v0.0.21',
  '2d636f33ef25882ddbe8ca73d0b24e90aa4720e8d016e8c40a72edfb5bc17907': 'v0.0.23',
};

// What provision.cjs sends in compose_file besides the compose and the keys; the
// app-compose must carry each as sent.
const SENT = {
  name: '',
  public_logs: true,
  public_sysinfo: true,
  public_tcbinfo: true,
  secure_time: false,
  port_policy: { ports: [{ port: 443, pp: true }], restrict_mode: false },
};

// What the platform must have filled in: the app's keys come from Phala's KMS
// (kms: 'PHALA'), not a key the host provides; the dstack gateway fronts it (443
// with PROXY protocol, port_policy); docker compose runs it.
const PLATFORM = {
  kms_enabled: true,
  key_provider: 'kms',
  local_key_provider_enabled: false,
  gateway_enabled: true,
  runner: 'docker-compose',
};

function sha256(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function show(v) {
  return v === undefined ? 'missing' : JSON.stringify(v);
}

// checkAppCompose(text, {compose, keys}) → {pre_launch_script: {sha256, version}
// | null, key_provider_id}. Throws an Error naming every way the app-compose is
// not what was asked for. text is the app-compose as provision returned it;
// compose is the docker-compose file sent; keys the env keys sent, in order.
function checkAppCompose(text, { compose, keys }) {
  let ac;
  try {
    ac = JSON.parse(text);
  } catch (err) {
    throw new Error(`the app-compose is not JSON: ${err.message}`);
  }
  if (ac === null || typeof ac !== 'object' || Array.isArray(ac)) throw new Error('the app-compose is not a JSON object');

  const wrong = [];
  if (ac.docker_compose_file !== compose) {
    wrong.push(typeof ac.docker_compose_file === 'string'
      ? `docker_compose_file is not the compose sent (sha256 ${sha256(ac.docker_compose_file)}, sent ${sha256(compose)})`
      : `docker_compose_file is ${show(ac.docker_compose_file)}, not the compose sent`);
  }
  // Order included: the CVM takes the env keys in this order, and the order is
  // hashed into compose_hash like the keys themselves.
  if (!isDeepStrictEqual(ac.allowed_envs, keys)) {
    wrong.push(`allowed_envs is ${show(ac.allowed_envs)}, not the keys sent, in their order: ${JSON.stringify(keys)}`);
  }
  for (const [k, want] of Object.entries({ ...SENT, ...PLATFORM })) {
    if (!isDeepStrictEqual(ac[k], want)) wrong.push(`${k} is ${show(ac[k])}, not ${JSON.stringify(want)}`);
  }
  // The older name of gateway_enabled; dstack reads either, so neither may say no.
  if (ac.tproxy_enabled !== undefined && ac.tproxy_enabled !== true) {
    wrong.push(`tproxy_enabled is ${show(ac.tproxy_enabled)}, not true`);
  }
  if (!Array.isArray(ac.features) || !ac.features.includes('kms')) {
    wrong.push(`features is ${show(ac.features)}, without "kms"`);
  }
  // Code the CVM would run besides the compose and the pre-launch script.
  if (!(ac.init_script === undefined || ac.init_script === ''
    || (Array.isArray(ac.init_script) && ac.init_script.length === 0))) {
    wrong.push(`init_script is ${show(ac.init_script)}, not empty`);
  }
  if (ac.bash_script !== undefined && ac.bash_script !== null && ac.bash_script !== '') {
    wrong.push(`bash_script is ${show(ac.bash_script)}, not absent`);
  }
  if (ac.no_instance_id === true) wrong.push('no_instance_id is true');
  if (typeof ac.key_provider_id !== 'string' || ac.key_provider_id === '') {
    wrong.push(`key_provider_id is ${show(ac.key_provider_id)}, not a key`);
  }

  let pre = null;
  if (ac.pre_launch_script !== undefined && ac.pre_launch_script !== null && ac.pre_launch_script !== '') {
    if (typeof ac.pre_launch_script !== 'string') {
      wrong.push(`pre_launch_script is ${show(ac.pre_launch_script)}, not a script`);
    } else {
      const h = sha256(ac.pre_launch_script);
      const m = /Pre-Launch Script (v[0-9][0-9.]*)/.exec(ac.pre_launch_script);
      const said = m ? m[1] : 'no version line';
      if (KNOWN_PRE_LAUNCH_SCRIPTS[h]) {
        pre = { sha256: h, version: KNOWN_PRE_LAUNCH_SCRIPTS[h] };
      } else {
        wrong.push(`pre_launch_script is one this deploy does not know (sha256 ${h}, says ${said}); read it, then add it to KNOWN_PRE_LAUNCH_SCRIPTS in deploy/phala/app-compose.cjs`);
      }
    }
  }

  if (wrong.length) {
    throw new Error(`the app-compose provision returned is not what was asked for:\n  - ${wrong.join('\n  - ')}`);
  }
  return { pre_launch_script: pre, key_provider_id: ac.key_provider_id };
}

module.exports = { checkAppCompose, KNOWN_PRE_LAUNCH_SCRIPTS };
