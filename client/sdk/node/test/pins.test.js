// The pinned copies under src/pins must equal the ones the Go verifier embeds: the
// two verifiers must judge by the same deployments and the same OS images.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

for (const [pin, source] of [
  ['deployments.json', '../../../registry/deployments.json'],
  ['osimages.json', '../../../evidence/osimages.json'],
]) {
  test(`src/pins/${pin} equals client/${source.slice(9)}`, () => {
    const a = readFileSync(new URL(`../src/pins/${pin}`, import.meta.url));
    const b = readFileSync(new URL(source, import.meta.url));
    assert.ok(a.equals(b), `src/pins/${pin} differs: run npm run sync-pins`);
  });
}
