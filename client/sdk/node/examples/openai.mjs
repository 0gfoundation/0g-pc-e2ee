// node examples/openai.mjs  (ZG_API_KEY, optionally GATEWAY=router-api-staging.0g.ai)
import OpenAI from 'openai';
import { fetch } from 'undici';
import { createGatewayDispatcher } from '../src/index.js';

const gateway = process.env.GATEWAY ?? 'router-api.0g.ai';
const dispatcher = createGatewayDispatcher({ domains: [gateway] });
const client = new OpenAI({ baseURL: `https://${gateway}/v1`, apiKey: process.env.ZG_API_KEY, fetch, fetchOptions: { dispatcher } });

try {
  const r = await client.chat.completions.create({ model: process.env.MODEL ?? 'glm-5', messages: [{ role: 'user', content: 'Say hi.' }] });
  console.log(r.choices[0].message.content);
} catch (e) {
  console.error(e.cause?.cause?.message ?? e.cause?.message ?? e.message);
  process.exitCode = 1;
} finally {
  await dispatcher.close();
}
