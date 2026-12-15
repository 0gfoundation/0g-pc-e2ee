// The dstack event log (RTMR3) and the compose hash a quote's mr_config_id commits to
// (protocol/GATEWAY-EVIDENCE.md V5, V6). A port of client/evidence/rtmr3.go and
// mrconfig.go; read those for why each rule is what it is.
//
// V1 carries the compose hash in the clear. V3 (dstack 0.6) commits to a JSON document
// the host wrote at launch, which is not in the quote reply; it is rebuilt from the boot
// events the guest logged into RTMR3, once the log replays to the verified RTMR3.

import { createHash } from 'node:crypto';

export class UnsupportedMrConfig extends Error {}
export class NoEventLog extends Error {}

const SYSTEM_READY = 'system-ready';
const ONCE = new Set(['app-id', 'compose-hash', 'gpu-policy-hash', 'instance-id', 'key-provider']);
// dstack-types KeyProviderKind, as the V3 document names it. The guest logs "local-sgx" for Local.
const KEY_PROVIDER_KINDS = { none: 'none', kms: 'kms', 'local-sgx': 'local', tpm: 'tpm' };

const absent = (v) => v === undefined || v === null || v === '';
// A JSON value that may itself be a JSON document encoded as a string.
const unwrap = (v) => (typeof v === 'string' && v !== '' ? JSON.parse(v) : v);

/** The event log entries in a quote.json, from event_log or tcb_info.event_log. */
export function eventLogOf(quoteJson) {
  const outer = JSON.parse(Buffer.from(quoteJson).toString('utf8'));
  let log = unwrap(outer.event_log);
  if (absent(log)) {
    const tcb = unwrap(outer.tcb_info);
    if (!absent(tcb)) log = unwrap(tcb.event_log);
  }
  if (absent(log)) throw new NoEventLog('quote.json carries no event log');
  if (!Array.isArray(log)) throw new Error('the event log is not a list');
  return log;
}

/** SHA-384(le32(event_type) ‖ ":" ‖ event ‖ ":" ‖ payload), as dstack extends RTMR3. */
export function eventDigest(eventType, event, payload) {
  const ty = Buffer.alloc(4);
  ty.writeUInt32LE(eventType >>> 0);
  return createHash('sha384').update(ty).update(':').update(event, 'utf8').update(':').update(payload).digest();
}

/**
 * V5: replays the log's RTMR3 entries and requires the result to equal rtmr3. Returns
 * those entries with their payloads decoded.
 */
export function replayRtmr3(quoteJson, rtmr3) {
  const entries = eventLogOf(quoteJson);
  let mr = Buffer.alloc(48);
  const out = [];
  entries.forEach((e, i) => {
    if (e.imr !== 3) return; // the firmware's registers: compared as the boot chain, not replayed
    if (typeof e.event_payload !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(e.event_payload)) {
      throw new Error(`event log entry ${i} (${JSON.stringify(e.event)}): the payload is not hex`);
    }
    const payload = Buffer.from(e.event_payload, 'hex');
    const d = eventDigest(Number(e.event_type), String(e.event ?? ''), payload);
    mr = createHash('sha384').update(mr).update(d).digest();
    out.push({ event: String(e.event ?? ''), payload });
  });
  if (!mr.equals(Buffer.from(rtmr3))) {
    throw new Error(`the event log does not replay to the quote's RTMR3 (replayed ${mr.toString('hex')}, quote ${Buffer.from(rtmr3).toString('hex')})`);
  }
  return out;
}

/** The boot events before system-ready that a V3 document is rebuilt from. */
export function bootEvents(log) {
  const b = { initScriptHashes: [] };
  const seen = new Set();
  let ready = false;
  for (const e of log) {
    if (e.event === SYSTEM_READY) {
      ready = true;
      break;
    }
    if (ONCE.has(e.event)) {
      if (seen.has(e.event)) throw new Error(`the event log carries ${JSON.stringify(e.event)} twice before system-ready`);
      seen.add(e.event);
    }
    switch (e.event) {
      case 'app-id': b.appId = e.payload; break;
      case 'compose-hash': b.composeHash = e.payload; break;
      case 'gpu-policy-hash': b.gpuPolicyHash = e.payload; break;
      case 'instance-id': b.instanceId = e.payload; break;
      case 'init-script-hash': b.initScriptHashes.push(e.payload); break;
      case 'key-provider': Object.assign(b, parseKeyProvider(e.payload)); break;
    }
  }
  if (!ready) throw new Error('the event log has no system-ready entry');
  if (!b.composeHash || b.composeHash.length !== 32) {
    throw new Error(`the event log's compose-hash is ${b.composeHash?.length ?? 0} bytes, want 32`);
  }
  if (!b.keyProvider) throw new Error('the event log has no key-provider entry');
  return b;
}

function parseKeyProvider(payload) {
  let kp;
  try {
    kp = JSON.parse(payload.toString('utf8'));
  } catch (e) {
    throw new Error(`the key-provider event is not JSON: ${e.message}`);
  }
  const kind = Object.hasOwn(KEY_PROVIDER_KINDS, kp?.name) ? KEY_PROVIDER_KINDS[kp.name] : undefined;
  if (!kind) throw new Error(`the key-provider event names ${JSON.stringify(kp?.name)}, a provider this reader does not know`);
  const id = kp.id ?? '';
  if (typeof id !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(id)) throw new Error('the key-provider event\'s id is not hex');
  // The document carries the id exactly as logged, case included.
  return { keyProvider: kind, keyProviderId: id };
}

// RFC 8785 for these values (ASCII keys, strings, one small integer, string lists):
// sorted keys, no whitespace.
function jcs(doc) {
  const keys = Object.keys(doc).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(doc[k])}`).join(',')}}`;
}

/** Every V3 document the guest would have accepted for this boot, serialized. */
export function v3Candidates(b) {
  const hex = (x) => Buffer.from(x).toString('hex');
  const optional = [];
  if (b.appId?.length > 0) optional.push(['app_id', hex(b.appId)]);
  if (b.gpuPolicyHash !== undefined) optional.push(['gpu_policy_hash', hex(b.gpuPolicyHash)]);
  if (b.keyProviderId) optional.push(['key_provider_id', b.keyProviderId]);
  optional.push(['init_script_hashes', b.initScriptHashes.map(hex)]);
  const docs = [];
  for (let mask = 0; mask < 1 << optional.length; mask++) {
    const doc = { version: 3, compose_hash: hex(b.composeHash), key_provider: b.keyProvider };
    if (b.instanceId?.length > 0) doc.instance_id = hex(b.instanceId);
    optional.forEach(([k, v], i) => {
      if (mask & (1 << i)) doc[k] = v;
    });
    docs.push(jcs(doc));
  }
  return docs;
}

/** 0x03 ‖ SHA-256("dstack-mr-config-v3:" ‖ 0x00 ‖ document) ‖ zero padding to 48 bytes. */
export function mrConfigIdV3(document) {
  const id = Buffer.alloc(48);
  id[0] = 3;
  createHash('sha256').update('dstack-mr-config-v3:').update(Buffer.from([0])).update(document, 'utf8').digest().copy(id, 1);
  return id;
}

/**
 * V6's first half: the compose hash (Buffer, 32 bytes) mr_config_id commits to. For a
 * V3 mr_config_id, `log` is replayRtmr3's result. Throws UnsupportedMrConfig when this
 * reader cannot establish one.
 */
export function composeHashOf(mrConfigId, log) {
  const id = Buffer.from(mrConfigId);
  if (id[0] === 1) {
    const i = id.subarray(33).findIndex((x) => x !== 0);
    if (i >= 0) throw new UnsupportedMrConfig(`mr_config_id v1 padding byte ${33 + i} is not zero`);
    const h = id.subarray(1, 33);
    if (h.every((x) => x === 0)) throw new UnsupportedMrConfig('mr_config_id v1 compose_hash is all zero');
    return Buffer.from(h);
  }
  if (id[0] !== 3) throw new UnsupportedMrConfig(`mr_config_id version ${id[0]}`);
  let ev, docs;
  try {
    ev = bootEvents(log);
    docs = v3Candidates(ev);
  } catch (e) {
    throw new UnsupportedMrConfig(`version 3: ${e.message}`);
  }
  if (docs.some((d) => mrConfigIdV3(d).equals(id))) return Buffer.from(ev.composeHash);
  throw new UnsupportedMrConfig(
    `version 3: none of the ${docs.length} documents the event log allows reproduces mr_config_id ` +
      '(the host may have declared a field this reader does not know)',
  );
}

/** app_id and instance_id the CVM logged at boot, hex; empty strings when absent. */
export function bootIdentity(log) {
  try {
    const b = bootEvents(log);
    const hex = (x) => (x ? Buffer.from(x).toString('hex') : '');
    return { appId: hex(b.appId), instanceId: hex(b.instanceId), keyProvider: b.keyProvider };
  } catch {
    return { appId: '', instanceId: '', keyProvider: '' };
  }
}
