import { createHash, createPrivateKey, createPublicKey, sign, verify as verifySignature, type KeyObject } from 'node:crypto';
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { physicalFs, assertNewOutputPath, assertSafeDirectory, assertSafeOutputPath, hashRegularFile, readRegularFile } from './core-fs.js';
import { inspectFiles, type ExposureFinding } from './inspect.js';
import { identify, extensionHint, supportedFormats } from './formats.js';
import { pluginSpecs, evaluatePlugins, type PluginSpec, type SecurityPlugin } from './plugins.js';
import { projections, projectArtifact, type Projection } from './projection.js';
import { stripMetadata } from './transform.js';
import { reviewComments } from './comments.js';
import { matchesGlob } from 'node:path';
import { scanAsar, writeAsar, type AsarSnapshot } from './asar.js';

export interface PreviewOptions { input: string; policy: string; profile?: string; expectedPolicyHash?: string; plugins?: readonly SecurityPlugin[] }
export interface BuildOptions extends PreviewOptions { planId: string; out: string; signingKey: string }
export interface VerifyOptions { output: string; publicKey: string; asar?: string }
export interface PreviewResult {
  planId: string;
  keep: string[];
  redacted: string[];
  metadataCleaned: string[];
  projected: string[];
  remove: string[];
  profile?: string;
  blocked: Array<{ path: string; plugin?: string; reason: 'plugin' | 'denyFormat' | 'serverOnly' | 'denyPath' | 'denySha256' | 'denyGlob' | 'required' | 'size' | ExposureFinding['kind'] }>;
}

interface Policy {
  projections: Projection[];
  plugins: PluginSpec[];
  strip: string[];
  serverOnly: string[];
  denyFormats: string[];
  redact?: boolean;
  terms: string[];
  profile?: string;
  remove: string[];
  denyPaths: string[];
  denySha256: string[];
  denyGlobs: string[];
  required: string[];
  blockFindings: string[];
  maxFileBytes?: number;
}
export interface FileEntry { path: string; size: number; sha256: string }
interface Manifest { version: 1; directories: string[]; files: FileEntry[] }
interface Snapshot { single: boolean; edits: Map<string, Buffer>; root: string; policyBytes: Buffer; policy: Policy; directories: string[]; files: FileEntry[]; result: PreviewResult; archive?: AsarSnapshot }

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');
const compare = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;
const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);

function validRelativePath(value: string): boolean {
  return value.length > 0 && !value.includes('\\') && !value.includes('\0') && !isAbsolute(value) &&
    value.split('/').every(part => part !== '' && part !== '.' && part !== '..' && !/[<>:"|?*\x00-\x1f]/.test(part) &&
      !/[. ]$/.test(part) && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part));
}

const findings = ['sensitive-comment', 'unparsed-javascript', 'sensitive-map', 'format-mismatch', 'invalid-structure', 'unsafe-archive', 'format-limit', 'remote-script', 'debug-metadata', 'source-map', 'embedded-source', 'mapping-url', 'debug-symbols', 'private-key', 'environment', 'invalid-map', 'scan-limit', 'plaintext-secret'];

export function parsePolicy(bytes: Buffer, selected?: string): Policy {
  const doc: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!isRecord(doc)) throw new Error('Invalid policy');
  if (doc.version === 1 && selected === undefined) {
    const { version, ...rules } = doc;
    return parseRules(rules, false);
  }
  if (doc.version !== 2 || !isRecord(doc.profiles) || typeof doc.active !== 'string' ||
      Object.keys(doc).some(key => !['version', 'profiles', 'active'].includes(key))) throw new Error('Invalid policy version or profile');
  const profiles = new Map<string, Policy>();
  for (const [name, rules] of Object.entries(doc.profiles)) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(name) || !isRecord(rules)) throw new Error('Invalid profile');
    profiles.set(name, { ...parseRules(rules, true), profile: name });
  }
  const policy = profiles.get(selected ?? doc.active);
  if (!policy || !profiles.has(doc.active)) throw new Error('Unknown policy profile');
  return policy;
}

function parseRules(value: Record<string, unknown>, advanced: boolean): Policy {
  const keys = ['remove', 'denyPaths', 'denySha256'];
  if (advanced) keys.push('projections', 'plugins', 'denyFormats', 'stripMetadata', 'serverOnlyTerms', 'sensitiveCommentTerms', 'redactSensitiveComments', 'denyGlobs', 'required', 'blockFindings', 'maxFileBytes');
  if (Object.keys(value).some(key => !keys.includes(key))) throw new Error('Unknown policy field');
  const list = (name: string): string[] => {
    const items = value[name] === undefined ? [] : value[name];
    if (!Array.isArray(items) || !items.every(item => typeof item === 'string')) throw new Error(`Invalid policy field: ${name}`);
    if (new Set(items).size !== items.length) throw new Error(`Duplicate policy entry: ${name}`);
    return items as string[];
  };
  const terms = list('sensitiveCommentTerms').map(t => t.normalize('NFKC').trim().toLowerCase());
  if (terms.length > 64 || terms.some(t => !t || t.length > 128)) throw new Error('Invalid sensitive comment terms');
  const strip = list('stripMetadata');
  const serverOnly = list('serverOnlyTerms').map(term => term.normalize('NFKC').toLowerCase().trim());
  if (serverOnly.length > 64 || serverOnly.some(term => !term || term.length > 128)) throw new Error('Invalid server-only terms');
  const denyFormats = list('denyFormats');
  if (denyFormats.some(format => !supportedFormats.includes(format))) throw new Error('Unknown denied format');
  const policy: Policy = { projections:projections(value.projections === undefined ? [] : value.projections), plugins: pluginSpecs(value.plugins === undefined ? [] : value.plugins), denyFormats, strip, serverOnly, terms, denyGlobs: list('denyGlobs'), required: list('required'), blockFindings: list('blockFindings'), remove: list('remove'), denyPaths: list('denyPaths'), denySha256: list('denySha256') };
  if (value.redactSensitiveComments !== undefined) {
    if (typeof value.redactSensitiveComments !== 'boolean') throw new Error('Invalid comment policy');
    policy.redact = value.redactSensitiveComments;
  }
  if (value.maxFileBytes !== undefined) {
    if (typeof value.maxFileBytes !== 'number' || !Number.isSafeInteger(value.maxFileBytes) || value.maxFileBytes < 1) throw new Error('Invalid maxFileBytes');
    policy.maxFileBytes = value.maxFileBytes;
  }
  if (policy.blockFindings.some(kind => !findings.includes(kind))) throw new Error('Unknown finding');
  for (const glob of policy.denyGlobs) {
    if (!glob || glob.length > 256 || !/^[A-Za-z0-9_.*? /-]+$/.test(glob) ||
        glob.split('/').some(part => !part || part === '.' || part === '..')) throw new Error('Invalid deny glob');
  }
  if (![...policy.projections.map(p=>p.path), ...strip, ...policy.required, ...policy.remove, ...policy.denyPaths].every(validRelativePath)) throw new Error('Invalid policy path');
  if (!policy.denySha256.every(hash => /^[0-9a-f]{64}$/.test(hash))) throw new Error('Invalid policy SHA-256');
  return policy;
}

export async function scanFiles(root: string): Promise<{ directories: string[]; files: FileEntry[] }> {
  const files: FileEntry[] = [];
  const directories: string[] = [];
  const names = new Set<string>();
  async function visit(directory: string, prefix: string): Promise<void> {
    const entries = await physicalFs.promises.readdir(directory, { withFileTypes: true });
    entries.sort((a, b) => compare(a.name, b.name));
    for (const entry of entries) {
      const path = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (!validRelativePath(path)) throw new Error(`Unsupported package path: ${path}`);
      const folded = path.normalize('NFC').toLowerCase();
      if (names.has(folded)) throw new Error(`Colliding package path: ${path}`);
      names.add(folded);
      const full = join(directory, entry.name);
      const stat = await physicalFs.promises.lstat(full);
      if (stat.isSymbolicLink()) throw new Error(`Links are not supported: ${path}`);
      if (stat.isDirectory()) {
        directories.push(path);
        await visit(full, path);
      } else if (stat.isFile()) {
        const digest = await hashRegularFile(full);
        files.push({ path, ...digest });
      } else {
        throw new Error(`Unsupported package entry: ${path}`);
      }
    }
  }
  await visit(root, '');
  return { directories: directories.sort(compare), files: files.sort((a, b) => compare(a.path, b.path)) };
}

function ensureApplication(files: FileEntry[], packageBytes: Buffer, removed: Set<string>): void {
  if (!files.some(file => file.path === 'package.json') || removed.has('package.json')) throw new Error('package.json must be retained');
  const packageEntry = files.find(file => file.path === 'package.json');
  if (!packageEntry || packageEntry.size !== packageBytes.length || packageEntry.sha256 !== sha256(packageBytes)) throw new Error('package.json changed during inspection');
  const packageData: unknown = JSON.parse(packageBytes.toString('utf8'));
  if (!isRecord(packageData) || typeof packageData.main !== 'string') {
    throw new Error('package.json must contain a relative main file');
  }
  const main = packageData.main.startsWith('./') ? packageData.main.slice(2) : packageData.main;
  if (!validRelativePath(main) || !files.some(file => file.path === main) || removed.has(main)) throw new Error('Application main file must be retained');
}

async function snapshot(options: PreviewOptions, prepared = false): Promise<Snapshot> {
  const input = resolve(options.input);
  const inputStat = await fs.lstat(input);
  if (inputStat.isSymbolicLink()) throw new Error('Input cannot be a link');
  const root = inputStat.isDirectory() ? assertSafeDirectory(input) : join(assertSafeDirectory(dirname(input)), basename(input));
  const single = inputStat.isFile() && !root.toLowerCase().endsWith('.asar');
  if (!inputStat.isDirectory() && !inputStat.isFile()) throw new Error('Unsupported input');
  if (single && !validRelativePath(basename(root))) throw new Error('Unsafe input filename');
  if (prepared && (single || inputStat.isDirectory())) throw new Error('Prepared input must be ASAR');
  const policyBytes = readRegularFile(resolve(options.policy), 1024 * 1024);
  if (options.expectedPolicyHash !== undefined && sha256(policyBytes) !== options.expectedPolicyHash) throw new Error('Policy hash mismatch');
  const policy = parsePolicy(policyBytes, options.profile);
  const archive = inputStat.isDirectory() || single ? undefined : await scanAsar(root);
  const source = single ? dirname(root) : root;
  const { directories, files } = single ? { directories: [], files: [{ path: basename(root), ...await hashRegularFile(root) }] } :
    archive ?? await scanFiles(root);
  const filePaths = new Set(files.map(file => file.path));
  for (const path of policy.remove) {
    if (prepared && (filePaths.has(path) || directories.includes(path))) throw new Error(`Removal path is still present: ${path}`);
    if (!prepared && !filePaths.has(path)) throw new Error(`Removal path not found: ${path}`);
  }
  const removed = new Set(prepared ? [] : policy.remove);
  if (single) {
    if (removed.size) throw new Error('Cannot remove standalone input');
  } else {
    const packageBytes = archive ? await archive.readEntry('package.json', 1024 * 1024) : readRegularFile(join(root, 'package.json'), 1024 * 1024);
    ensureApplication(files, packageBytes, removed);
  }
  const blocked: PreviewResult['blocked'] = [];
  for (const file of files) {
    if (policy.denyPaths.includes(file.path)) blocked.push({ path: file.path, reason: 'denyPath' });
    if (policy.denySha256.includes(file.sha256)) blocked.push({ path: file.path, reason: 'denySha256' });
  }
  for (const path of policy.required) {
    if (!filePaths.has(path) || removed.has(path)) blocked.push({ path, reason: 'required' });
  }
  for (const file of files) {
    if (policy.denyGlobs.some(pattern => matchesGlob(file.path, pattern))) blocked.push({ path: file.path, reason: 'denyGlob' });
    if (policy.maxFileBytes && file.size > policy.maxFileBytes) blocked.push({ path: file.path, reason: 'size' });
  }
  const edits = new Map<string, Buffer>();
  const byPath = new Map(files.map(file => [file.path, file]));
  const metadataCleaned: string[] = [];
  const redacted: string[] = [];
  async function read(path: string) {
    const bytes = archive ? await archive.readEntry(path, 8388608) : readRegularFile(join(source,path), 8388608);
    if (sha256(bytes) !== byPath.get(path)?.sha256) throw new Error('Input changed during review');
    return bytes;
  }
  const projected:string[] = [];
  for (const spec of policy.projections) {
    const {path}=spec;
    if (!filePaths.has(path) || removed.has(path) || policy.strip.includes(path)) throw new Error('Invalid projection target');
    if (spec.type==='sqlite') {
      for (const suffix of ['-wal','-shm','-journal']) {
        if (filePaths.has(path+suffix)) throw new Error('SQLite sidecars require a clean offline copy');
        if (single && physicalFs.lstatSync(root+suffix,{throwIfNoEntry:false})) {
          throw new Error('SQLite sidecars require a clean offline copy');
        }
      }
    }
    const original=await read(path);
    const result=await projectArtifact(spec,original);
    if (!original.equals(result)) {
      if (prepared) throw new Error('Projection missing from final package');
      edits.set(path,result);
      projected.push(path);
    }
  }
  for (const path of policy.strip) {
    if (!filePaths.has(path) || removed.has(path)) throw new Error('Metadata target must be retained');
    const original = await read(path);
    const clean = stripMetadata(path, original);
    if (!clean.equals(original)) {
      if (prepared) throw new Error('Metadata still present in final archive');
      edits.set(path, clean);
      metadataCleaned.push(path);
    }
  }
  const candidates = policy.blockFindings.length ? files : files.filter(f => /\.(?:[cm]?js|html?|map)$/i.test(f.path));
  const effective = (file: FileEntry) => {
    const edit = edits.get(file.path);
    return edit ? { ...file, size: edit.length, sha256: sha256(edit) } : file;
  };
  for (const { path, kind } of await inspectFiles(source, candidates.map(effective), archive, policy.terms, edits)) {
    const mandatory = !removed.has(path) && (['sensitive-comment', 'sensitive-map', 'unparsed-javascript', 'invalid-map'].includes(kind) ||
      (kind === 'scan-limit' && /\.(?:[cm]?js|html?|map)$/i.test(path)));
    if (mandatory && kind === 'sensitive-comment' && /\.[cm]?js$/i.test(path) && policy.redact && !prepared && !policy.blockFindings.includes(kind)) {
      const change = reviewComments(edits.get(path) ?? await read(path), policy.terms);
      if (change && !change.protected) {
        edits.set(path, change.bytes);
        redacted.push(path);
        continue;
      }
    }
    if (mandatory || (kind === 'scan-limit' && policy.blockFindings.length) || policy.blockFindings.includes(kind)) {
      blocked.push({ path, reason: kind });
    }
  }
  for (const file of files) {
    if (removed.has(file.path)) continue;
    const edit = edits.get(file.path);
    if (edit && policy.denySha256.includes(sha256(edit))) blocked.push({ path: file.path, reason: 'denySha256' });
    if (!policy.serverOnly.length && !policy.denyFormats.length) continue;
    if ((edit?.length ?? file.size) > 8388608) {
      blocked.push({ path: file.path, reason: 'scan-limit' });
      continue;
    }
    const content = edit ?? await read(file.path);
    if (policy.denyFormats.length) {
      const { format } = identify(file.path,content.subarray(0,65536),content.length);
      const hint = extensionHint(file.path);
      if (policy.denyFormats.includes(format) || (hint && policy.denyFormats.includes(hint))) {
        blocked.push({ path:file.path, reason:'denyFormat' });
      }
    }
    if (!policy.serverOnly.length) continue;
    const text = content.toString('utf8').normalize('NFKC').toLowerCase();
    if (policy.serverOnly.some(term => text.includes(term))) blocked.push({ path: file.path, reason: 'serverOnly' });
  }
  if (policy.plugins.length || options.plugins?.length) {
    const planned = files.filter(file => !removed.has(file.path)).map(effective);
    for (const finding of evaluatePlugins(policy.plugins, planned, options.plugins)) blocked.push(finding);
  }
  const archiveIdentity = archive ? { size: archive.archiveSize, sha256: archive.archiveSha256, sidecarExists: archive.sidecarExists, unpackedDirectories: archive.unpackedDirectories } : undefined;
  const planId = sha256(Buffer.from(JSON.stringify({ version: 1, root, single, prepared, edits: [...edits].map(([p, b]) => [p, sha256(b)]), profile: policy.profile, policy: sha256(policyBytes), directories, files, archive: archiveIdentity }), 'utf8'));
  return { single, root, policyBytes, edits, policy, directories, files, archive, result: { planId, redacted, metadataCleaned, projected, profile: policy.profile, keep: files.filter(file => !removed.has(file.path)).map(file => file.path), remove: files.filter(file => removed.has(file.path)).map(file => file.path), blocked } };
}

function plannedFiles(state: Snapshot) {
  const kept = new Set(state.result.keep);
  return state.files.filter(file => kept.has(file.path)).map(file => {
    const edit = state.edits.get(file.path);
    return edit ? { ...file, size: edit.length, sha256: sha256(edit) } : file;
  });
}

export async function reviewPlan(options: PreviewOptions) {
  const state = await snapshot(options);
  const planned = plannedFiles(state);
  const root = state.single ? dirname(state.root) : state.root;
  const before = await inspectFiles(root, state.files, state.archive, state.policy.terms);
  const after = await inspectFiles(root, planned, state.archive, state.policy.terms, state.edits);
  return { plan: state.result, input: state.files, planned, directories: state.directories,
    archive: !!state.archive, before, after, policyDigest: sha256(state.policyBytes) };
}

export async function preview(options: PreviewOptions): Promise<PreviewResult> {
  return (await snapshot(options)).result;
}

export async function previewPreparedAsar(options: PreviewOptions): Promise<PreviewResult> {
  return (await snapshot(options, true)).result;
}

export async function applyDirectoryPlan(options: PreviewOptions & { planId: string }): Promise<void> {
  const initial = await snapshot(options);
  if (initial.archive || initial.single) throw new Error('Expected a directory');
  if (initial.result.planId !== options.planId) throw new Error('Preview is stale; run preview again');
  if (initial.result.blocked.length) throw new Error('Policy blocks release');
  for (const [path, bytes] of initial.edits) {
    const target = join(initial.root, path);
    if (sha256(readRegularFile(target, 8388608)) !== initial.files.find(f => f.path === path)?.sha256) throw new Error('Input changed');
    const temporary = target + '.ifla-redacted';
    await fs.writeFile(temporary, bytes, { flag: 'wx', mode: (await fs.stat(target)).mode });
    await fs.rename(temporary, target);
  }
  for (const path of initial.result.remove) {
    const target = join(initial.root, ...path.split('/'));
    assertSafeDirectory(dirname(target));
    const expected = initial.files.find(file => file.path === path);
    const actual = await hashRegularFile(target);
    if (!expected || expected.size !== actual.size || expected.sha256 !== actual.sha256) throw new Error('Input changed during removal');
    await fs.unlink(target);
  }
}

export function loadPublicKey(path: string, output: string): KeyObject {
  const packageRoot = assertSafeDirectory(output);
  const absolute = resolve(path);
  const physicalKey = join(assertSafeDirectory(dirname(absolute)), basename(absolute));
  const keyRelation = relative(packageRoot, physicalKey);
  if (keyRelation === '' || (!isAbsolute(keyRelation) && keyRelation !== '..' && !keyRelation.startsWith(`..${sep}`))) throw new Error('Public key must be outside output');
  const pem = readRegularFile(physicalKey, 1024 * 1024).toString('utf8');
  const match = /^\s*-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----\s*$/.exec(pem);
  if (!match) throw new Error('Public key must be a single SPKI PEM');
  const encoded = match[1].replace(/\s/g, '');
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('Invalid public key PEM');
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Public key must be Ed25519');
  if (!key.export({ format: 'der', type: 'spki' }).equals(Buffer.from(encoded, 'base64'))) throw new Error('Invalid SPKI public key');
  return key;
}

export function authenticateManifest(bytes: Buffer, signature: Buffer, key: KeyObject): Manifest {
  if (signature.length !== 64 || !verifySignature(null, bytes, key, signature)) throw new Error('Manifest signature verification failed');
  const manifest: unknown = JSON.parse(bytes.toString('utf8'));
  if (!isRecord(manifest) || Object.keys(manifest).sort().join(',') !== 'directories,files,version' || manifest.version !== 1 || !Array.isArray(manifest.directories) || !manifest.directories.every(path => typeof path === 'string' && validRelativePath(path)) || !Array.isArray(manifest.files)) throw new Error('Invalid manifest');
  for (const item of manifest.files) {
    if (!isRecord(item) || Object.keys(item).sort().join(',') !== 'path,sha256,size' || typeof item.path !== 'string' || !validRelativePath(item.path) || !Number.isSafeInteger(item.size) || (item.size as number) < 0 || typeof item.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.sha256)) throw new Error('Invalid manifest file entry');
  }
  return manifest as unknown as Manifest;
}

async function signedInventory(output: string, key: KeyObject) {
  const root = assertSafeDirectory(output);
  const entries = (await fs.readdir(root)).sort(compare);
  if (JSON.stringify(entries) !== JSON.stringify(['app', 'manifest.json', 'manifest.sig'])) throw new Error('Unexpected output entries');
  const app = assertSafeDirectory(join(root, 'app'));
  const bytes = readRegularFile(join(root, 'manifest.json'), 16 * 1024 * 1024);
  const signature = readRegularFile(join(root, 'manifest.sig'), 64);
  const manifest = authenticateManifest(bytes, signature, key);
  const actual = await scanFiles(app);
  const valid = JSON.stringify(actual.directories) === JSON.stringify(manifest.directories) &&
    JSON.stringify(actual.files) === JSON.stringify(manifest.files);
  return { actual, manifest, valid, manifestSha256: sha256(bytes) };
}

export async function integrityReport(options: Pick<VerifyOptions, 'output' | 'publicKey'>) {
  const key = loadPublicKey(options.publicKey, options.output);
  const { actual, manifest, valid, manifestSha256 } = await signedInventory(options.output, key);
  const expected = new Map(manifest.files.map(file => [file.path, file]));
  const observed = new Map(actual.files.map(file => [file.path, file]));
  const issues: { path: string; kind: string }[] = [];
  let matched = 0, matchedBytes = 0;
  for (const file of manifest.files) {
    const found = observed.get(file.path);
    if (!found) issues.push({ path: file.path, kind: 'missing' });
    else if (file.size !== found.size || file.sha256 !== found.sha256) issues.push({ path: file.path, kind: 'changed' });
    else { matched++; matchedBytes += file.size; }
  }
  for (const { path } of actual.files) if (!expected.has(path)) issues.push({ path, kind: 'added' });
  const signedDirs = new Set(manifest.directories);
  const actualDirs = new Set(actual.directories);
  for (const path of signedDirs) if (!actualDirs.has(path)) issues.push({ path, kind: 'missing-directory' });
  for (const path of actualDirs) if (!signedDirs.has(path)) issues.push({ path, kind: 'added-directory' });
  if (!valid && !issues.length) issues.push({ path: '.', kind: 'noncanonical-inventory' });
  const coverage = (signed: number, present: number, verified: number, total: number) =>
    ({ signed, present, verified, total, percent: total ? Math.floor(10000 * verified / total) / 100 : 100 });
  const bytes = (files: FileEntry[]) => files.reduce((sum, file) => sum + file.size, 0);
  const paths = new Set([...expected.keys(), ...observed.keys()]);
  let totalBytes = 0;
  for (const path of paths) totalBytes += Math.max(expected.get(path)?.size ?? 0, observed.get(path)?.size ?? 0);
  const files = coverage(manifest.files.length, actual.files.length, matched, paths.size);
  return { valid, manifestSha256, signer: sha256(key.export({ type: 'spki', format: 'der' })),
    files, bytes: coverage(bytes(manifest.files), bytes(actual.files), matchedBytes, totalBytes), issues };
}

export async function verifyWithKey(output: string, key: KeyObject) {
  const { actual, valid, manifestSha256 } = await signedInventory(output, key);
  if (!valid) throw new Error('Package contents do not match manifest');
  return { files: actual.files.length, inventory: actual, manifestSha256 };
}

export async function verify(options: VerifyOptions): Promise<{ files: number }> {
  const verified = await verifyWithKey(options.output, loadPublicKey(options.publicKey, options.output));
  if (options.asar !== undefined) {
    const archive = await scanAsar(options.asar);
    const directories = archive.sidecarExists
      ? ['app.asar.unpacked', ...archive.unpackedDirectories.map(path => `app.asar.unpacked/${path}`)].sort(compare)
      : [];
    const files: FileEntry[] = [
      { path: 'app.asar', size: archive.archiveSize, sha256: archive.archiveSha256 },
      ...archive.files.filter(file => file.unpacked).map(file => ({ path: `app.asar.unpacked/${file.path}`, size: file.size, sha256: file.sha256 })),
    ].sort((a, b) => compare(a.path, b.path));
    if (JSON.stringify({ directories, files }) !== JSON.stringify(verified.inventory)) throw new Error('Release ASAR does not match signed package');
  }
  return { files: verified.files };
}

function containsPath(parent: string, path: string): boolean {
  const part = relative(parent, path);
  return part === '' || (!isAbsolute(part) && part !== '..' && !part.startsWith(`..${sep}`));
}

async function safeOutput(initial: Snapshot, requested: string): Promise<string> {
  if (initial.single) return assertNewOutputPath(requested);
  if (!initial.archive) return assertSafeOutputPath(initial.root, requested);
  const output = assertNewOutputPath(requested);
  if (containsPath(`${initial.root}.unpacked`, output) || containsPath(output, initial.root) || containsPath(output, `${initial.root}.unpacked`)) {
    throw new Error('Output must be separate from the input');
  }
  return output;
}

export async function buildInternal(options: Omit<BuildOptions, 'signingKey'> & { signingKey: string | KeyObject }, prepared: boolean): Promise<{ out: string; files: number }> {
  const initial = await snapshot(options, prepared);
  if (initial.result.planId !== options.planId) throw new Error('Preview is stale; run preview again');
  if (initial.result.blocked.length) throw new Error('Policy blocks release');
  let privateKey = options.signingKey;
  if (typeof privateKey === 'string') {
    const keyPath = resolve(privateKey);
    if (containsPath(initial.root, keyPath) || (initial.archive && containsPath(initial.root + '.unpacked', keyPath))) throw new Error('Signing key must be outside input');
    const keyBytes = readRegularFile(keyPath, 1024 * 1024);
    const keyHash = sha256(keyBytes);
    if (initial.files.some(file => file.sha256 === keyHash)) throw new Error('Signing key is present in input');
    privateKey = createPrivateKey(keyBytes);
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Signing key must be Ed25519');
  const output = await safeOutput(initial, options.out);
  const parent = dirname(output);
  const lock = `${output}.ifla-lock`;
  await fs.mkdir(lock);
  let stage: string | undefined;
  try {
    await safeOutput(initial, output);
    stage = await fs.mkdtemp(join(parent, '.ifla-stage-'));
    const app = join(stage, 'app');
    await fs.mkdir(app);
    const logicalFiles = plannedFiles(initial);
    if (initial.archive) {
      const target = join(app, 'app.asar');
      await writeAsar(initial.archive, target, new Set(initial.result.remove), initial.edits);
      const rebuilt = await scanAsar(target);
      if (JSON.stringify(rebuilt.directories) !== JSON.stringify(initial.directories) || JSON.stringify(rebuilt.files) !== JSON.stringify(logicalFiles)) throw new Error('Transformed ASAR contents do not match preview');
      if (initial.result.remove.length === 0 && !initial.edits.size && (rebuilt.archiveSize !== initial.archive.archiveSize || rebuilt.archiveSha256 !== initial.archive.archiveSha256 || rebuilt.sidecarExists !== initial.archive.sidecarExists || JSON.stringify(rebuilt.unpackedDirectories) !== JSON.stringify(initial.archive.unpackedDirectories))) throw new Error('ASAR copy differs from input');
    } else {
      for (const directory of initial.directories) {
        await fs.mkdir(join(app, ...directory.split('/')), { recursive: true });
      }
      for (const file of logicalFiles) {
        const target = join(app, ...file.path.split('/'));
        await fs.mkdir(dirname(target), { recursive: true });
        const original = initial.single ? initial.root : join(initial.root, file.path);
        const replacement = initial.edits.get(file.path);
        if (replacement) await fs.writeFile(target, replacement, { flag: 'wx', mode: (await fs.stat(original)).mode });
        else await fs.copyFile(original, target, constants.COPYFILE_EXCL);
      }
    }
    const physical = await scanFiles(app);
    if (!initial.archive && (JSON.stringify(physical.directories) !== JSON.stringify(initial.directories) || JSON.stringify(physical.files) !== JSON.stringify(logicalFiles))) throw new Error('Copied package contents do not match preview');
    const manifest: Manifest = { version: 1, ...physical };
    const bytes = Buffer.from(`${JSON.stringify(manifest)}\n`, 'utf8');
    await fs.writeFile(join(stage, 'manifest.json'), bytes, { flag: 'wx' });
    await fs.writeFile(join(stage, 'manifest.sig'), sign(null, bytes, privateKey), { flag: 'wx' });
    await verifyWithKey(stage, createPublicKey(privateKey));
    const current = await snapshot(options, prepared);
    if (current.result.planId !== initial.result.planId || current.result.blocked.length) throw new Error('Input changed during build');
    await safeOutput(initial, output);
    await fs.rename(stage, output);
    stage = undefined;
    return { out: output, files: physical.files.length };
  } finally {
    try {
      if (stage) await fs.rm(stage, { recursive: true, force: true });
    } finally {
      await fs.rmdir(lock);
    }
  }
}

export async function build(options: BuildOptions): Promise<{ out: string; files: number }> {
  return buildInternal(options, false);
}

export async function sealPreparedAsar(options: BuildOptions): Promise<{ out: string; files: number }> {
  return buildInternal(options, true);
}
