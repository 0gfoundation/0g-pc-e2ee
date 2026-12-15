// The stand-in's approved OS images (§8): a copy of client/evidence/osimages.json,
// which pcverify embeds (npm run sync-pins; test/pins.test.js checks they agree).

import { readFileSync } from 'node:fs';

const HEX48 = /^[0-9a-f]{96}$/;

export function parseOsImages(text) {
  const images = JSON.parse(text).images;
  if (!Array.isArray(images) || images.length === 0) throw new Error('osimages.json: no images');
  return images.map((im) => {
    for (const k of ['mrtd', 'rtmr1', 'rtmr2']) {
      if (!HEX48.test(im[k] ?? '')) throw new Error(`osimages.json: ${im.name}: ${k} is not 48 bytes of lowercase hex`);
    }
    return { name: im.name, mrtd: im.mrtd, rtmr1: im.rtmr1, rtmr2: im.rtmr2 };
  });
}

export const OS_IMAGES = parseOsImages(readFileSync(new URL('./pins/osimages.json', import.meta.url), 'utf8'));
