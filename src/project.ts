import { readdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { assertSafeDirectory, readRegularFile } from './core-fs.js';
import { parsePolicy, preview } from './core.js';

export async function discover(root: string, offset = 0, limit = 50) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(limit) || limit < 1 || limit > 500) {
    throw new Error('Invalid discovery page');
  }
  const candidates: string[] = [];
  let visited = 0;
  async function visit(directory: string, path: string, depth: number) {
    if (++visited > 10000 || depth > 64) throw new Error('Discovery limit exceeded');
    const entries = await readdir(assertSafeDirectory(directory), { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const relative = path ? path + '/' + entry.name : entry.name;
      if (entry.isDirectory()) {
        if (!['node_modules', '.git'].includes(entry.name) && !entry.name.endsWith('.asar.unpacked')) {
          await visit(join(directory, entry.name), relative, depth + 1);
        }
      } else if (entry.isFile()) {
        if (entry.name === 'package.json') candidates.push(path || '.');
        if (/\.asar$/i.test(entry.name)) candidates.push(relative);
      }
    }
  }
  await visit(root, '', 0);
  candidates.sort();
  return { total: candidates.length, candidates: candidates.slice(offset, offset + limit) };
}

export async function initPolicy(path: string) {
  const file = resolve(path);
  assertSafeDirectory(dirname(file));
  const policy = { version: 2, active: 'release', profiles: { release: {
    required: ['package.json'], denyGlobs: ['**/*.pem', '**/*.key', '**/vault.sqlite*'],
    blockFindings: ['format-mismatch', 'invalid-structure', 'unsafe-archive', 'format-limit', 'remote-script', 'debug-metadata', 'private-key', 'plaintext-secret', 'environment', 'embedded-source', 'debug-symbols', 'invalid-map'],
  } } };
  const bytes = Buffer.from(JSON.stringify(policy, null, 2) + '\n');
  parsePolicy(bytes);
  await writeFile(file, bytes, { flag: 'wx' });
  return { policy: file };
}

export function doctor(path: string) {
  const policy = parsePolicy(readRegularFile(path, 1024 * 1024));
  const node = process.versions.node;
  return { node, supported: node.startsWith('24.'), profile: policy.profile, contentScan: policy.blockFindings.length > 0 };
}

/** Never select a different candidate just because policy rejected the first. */
export async function autoPreview(root: string, policy: string, profile?: string) {
  const directory = assertSafeDirectory(root);
  const {total, candidates} = await discover(directory,0,2);
  if (total !== 1) throw new Error('Expected a single package candidate, found ' + total + '. Select an explicit input.');
  const input = join(directory,candidates[0]);
  const plan = await preview({ input,policy,profile });
  return { input, ...plan };
}
