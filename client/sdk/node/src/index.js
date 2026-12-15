// @0gfoundation/pc-gateway-verify — prototype.
//
//   import OpenAI from 'openai';
//   import { fetch } from 'undici';
//   import { createGatewayDispatcher } from '@0gfoundation/pc-gateway-verify';
//
//   const dispatcher = createGatewayDispatcher({ domains: ['router-api.0g.ai'] });
//   const client = new OpenAI({ baseURL: 'https://router-api.0g.ai/v1', apiKey, fetch, fetchOptions: { dispatcher } });
//
// Every connection the client opens is held after the TLS handshake until the
// certificate it presents is attested; otherwise the connection is closed and the
// request fails with GatewayNotAttested. Nothing of the request is sent before.
//
// Layers: attest/ (TDX quotes, DCAP, the registry, X.509: no runtime, nothing
// gateway-specific), dstack/ (the runtime's evidence format; tapp would sit beside
// it), gateway/ (this SDK: the V1–V6 record check, live and archived).

export { GatewayVerifier, GatewayNotAttested, createGatewayDispatcher } from './gateway/live.js';
export { verifyRecord, STEPS } from './gateway/record.js';
export { verifyArchivedCert } from './gateway/archive.js';
export { MapStore, DirStore } from './gateway/store.js';
export { DOMAIN_ENVIRONMENTS } from './gateway/domains.js';
export { Registry, DEPLOYMENTS } from './attest/registry.js';
export { OS_IMAGES } from './dstack/osimages.js';
