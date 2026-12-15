// A read-only file tree for evidence records: an in-memory map (tests, vectors) or a
// directory on disk (an archive checkout).

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

export class MapStore {
  /** @param {Map<string, Buffer>} files keyed by slash-separated relative path */
  constructor(files) {
    this.files = files;
  }
  read(p) {
    return this.files.get(p) ?? null;
  }
  /** Immediate children of dir: { name, dir } each. */
  list(dir) {
    const prefix = dir === '' ? '' : `${dir}/`;
    const seen = new Map();
    for (const p of this.files.keys()) {
      if (!p.startsWith(prefix)) continue;
      const rest = p.slice(prefix.length);
      const i = rest.indexOf('/');
      const name = i < 0 ? rest : rest.slice(0, i);
      seen.set(name, seen.get(name) || i >= 0);
    }
    return [...seen].map(([name, dir]) => ({ name, dir })).sort((a, b) => (a.name < b.name ? -1 : 1));
  }
}

export class DirStore {
  constructor(root) {
    this.root = root;
  }
  read(p) {
    try {
      return readFileSync(join(this.root, p));
    } catch {
      return null;
    }
  }
  list(dir) {
    try {
      return readdirSync(join(this.root, dir), { withFileTypes: true })
        .map((e) => ({ name: e.name, dir: e.isDirectory() }))
        .sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch {
      return [];
    }
  }
}
