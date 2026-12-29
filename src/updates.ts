import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { existsSync, lstatSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { Updater } from 'tuf-js';
import { assertSafeDirectory, readRegularFile } from './core-fs.js';
import { authenticateManifest, loadPublicKey, verify } from './core.js';
export { createRepository, type RepositoryOptions } from './repository.js';

export interface StoreOptions { store: string; publicKey: string }
export interface InstalledRelease { version: number; output: string }
export type HealthCheck = (release: InstalledRelease) => Promise<boolean>;
export interface UpdateOptions extends StoreOptions {
  baseUrl: string;
  trustedRoot: string;
  healthCheck: HealthCheck;
}

interface Slot { version: number; name: string; manifestHash: string }
interface State { active?: Slot; previous?: Slot; history?: Slot[]; highest: number; rootHash?: string }
const digest = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');

async function transaction<T>(store: string, action: (root: string, state: State) => Promise<T>): Promise<T> {
  const root = assertSafeDirectory(store);
  const path = join(root, 'state.sqlite');
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat && !stat.isFile()) throw new Error('Invalid state database');
  const db = new DatabaseSync(path);
  try {
    // OS-managed transaction locks are released even if the installer exits abruptly.
    db.exec('BEGIN IMMEDIATE');
    db.exec('CREATE TABLE IF NOT EXISTS activation (id INTEGER PRIMARY KEY, data TEXT NOT NULL)');
    const row = db.prepare('SELECT data FROM activation WHERE id=1').get();
    const state: State = row ? JSON.parse(String(row.data)) : { highest: 0 };
    // Migrate the earlier single-slot state inside the same transaction.
    state.history ??= state.previous ? [state.previous] : [];
    delete state.previous;
    const result = await action(root, state);
    db.prepare('INSERT OR REPLACE INTO activation VALUES (1, ?)').run(JSON.stringify(state));
    db.exec('COMMIT');
    return result;
  } finally {
    db.close();
  }
}

async function check(root: string, slot: Slot | undefined, publicKey: string): Promise<InstalledRelease> {
  if (!slot || !/^release-[A-Za-z0-9]{6}$/.test(slot.name)) throw new Error('No installed release in this slot');
  const output = join(root, slot.name);
  await verify({ output, publicKey });
  if (digest(readRegularFile(join(output, 'manifest.json'), 16 * 1024 * 1024)) !== slot.manifestHash) {
    throw new Error('Installed release identity mismatch');
  }
  return { version: slot.version, output };
}

export function currentRelease(options: StoreOptions) {
  return transaction(options.store, (root, state) => check(root, state.active, options.publicKey));
}

export function releaseHistory(options: Pick<StoreOptions, 'store'>) {
  return transaction(options.store, async (_, state) => ({
    active: state.active?.version, highest: state.highest,
    previous: state.history!.map(slot => slot.version).reverse(),
  }));
}

export function rollback(options: StoreOptions & { version?: number }) {
  return transaction(options.store, async (root, state) => {
    const history = state.history!;
    const index = options.version === undefined ? history.length - 1 : history.findIndex(slot => slot.version === options.version);
    if (index < 0) throw new Error('No installed release in this slot');
    const release = await check(root, history[index], options.publicKey);
    state.active = history[index];
    history.splice(index);
    return release;
  });
}

export function installUpdate(options: UpdateOptions) {
  const url = new URL(options.baseUrl);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('HTTPS required');
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return transaction(options.store, async (root, state) => {
    const seed = readRegularFile(options.trustedRoot, 512000);
    if (state.rootHash && state.rootHash !== digest(seed)) throw new Error('Trusted bootstrap root changed');
    const cache = join(root, 'metadata');
    if (!existsSync(cache)) await mkdir(cache);
    assertSafeDirectory(cache);
    const cachedRoot = join(cache, 'root.json');
    if (!state.rootHash) {
      // Bind the cache to this trust anchor even after an interrupted first download.
      if (existsSync(cachedRoot) && digest(readRegularFile(cachedRoot, 512000)) !== digest(seed)) {
        throw new Error('Bootstrap cache mismatch');
      }
      if (!existsSync(cachedRoot)) await writeFile(cachedRoot, seed, { flag: 'wx' });
    }
    for (const name of ['root', 'targets', 'timestamp', 'snapshot']) {
      const stat = lstatSync(join(cache, name + '.json'), { throwIfNoEntry: false });
      if (stat && !stat.isFile()) throw new Error('Unsafe metadata cache');
    }
    const updater = new Updater({ metadataDir: cache, metadataBaseUrl: new URL('metadata/', url).href,
      targetBaseUrl: new URL('targets/', url).href, config: { fetchTimeout: 30000, fetchRetries: 0 } });
    await updater.refresh();
    const target = await updater.getTargetInfo('manifest.json');
    const version = target?.custom.version;
    if (!target || typeof version !== 'number' || !Number.isSafeInteger(version) || version <= state.highest) {
      throw new Error('Expected a newer signed release');
    }
    if (target.length > 16 * 1024 * 1024) throw new Error('Oversized release manifest');
    const output = await mkdtemp(join(root, 'release-'));
    try {
      await updater.downloadTarget(target, join(output, 'manifest.json'));
      const signature = await updater.getTargetInfo('manifest.sig');
      if (!signature || signature.length !== 64) throw new Error('Invalid signature target');
      await updater.downloadTarget(signature, join(output, 'manifest.sig'));
      const bytes = readRegularFile(join(output, 'manifest.json'), 16 * 1024 * 1024);
      const manifest = authenticateManifest(bytes, readRegularFile(join(output, 'manifest.sig'), 64),
        loadPublicKey(options.publicKey, root));
      const app = join(output, 'app');
      await mkdir(app);
      for (const path of manifest.directories) await mkdir(join(app, path));
      for (const file of manifest.files) {
        const info = await updater.getTargetInfo(file.sha256);
        if (!info || info.length !== file.size || info.hashes.sha256 !== file.sha256) {
          throw new Error('Missing or inconsistent update target: ' + file.path);
        }
        await updater.downloadTarget(info, join(app, file.path));
      }
      const slot = { version, name: basename(output), manifestHash: digest(bytes) };
      const candidate = await check(root, slot, options.publicKey);
      if (await options.healthCheck(candidate) !== true) throw new Error('Update failed health check');
      const release = await check(root, slot, options.publicKey);
      state.rootHash = digest(seed);
      if (state.active) state.history!.push(state.active);
      state.active = slot;
      state.highest = version;
      return release;
    } catch (error) {
      await rm(output, { recursive: true, force: true });
      throw error;
    }
  });
}

export { serveRepository } from './serve.js';
