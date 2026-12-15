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

export { GatewayVerifier, GatewayNotAttested, createGatewayDispatcher } from './live.js';
export { verifyArchivedCert, verifyRecord, STEPS } from './archive.js';
export { MapStore, DirStore } from './store.js';
export { Registry, DEPLOYMENTS, DOMAIN_ENVIRONMENTS } from './registry.js';
export { OS_IMAGES } from './osimages.js';
