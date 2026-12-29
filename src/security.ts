import {
  createHash, createCipheriv, createDecipheriv, createPrivateKey, createPublicKey,
  generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify as verifySignature,
} from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { existsSync, lstatSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { assertSafeDirectory, containsPath, readRegularFile } from './core-fs.js';
import { buildInternal, verifyWithKey, parsePolicy, preview, loadPublicKey, type BuildOptions, type PreviewOptions } from './core.js';

export interface Vault {
  directory: string;
  masterKey: () => Promise<Uint8Array>;
}

export interface PublicRecord {
  id: string;
  publicKey: string;
  created: number;
  revoked: boolean;
}

interface Secrets {
  active: string;
  privateKey: string;
  keys: PublicRecord[];
  mtd?: Runtime;
}

const context = Buffer.from('IFLA/vault/v1');
function encrypt(state: Secrets, key: Buffer) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(context);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(state)), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
}

function decrypt(data: Buffer, key: Buffer): Secrets {
  if (data.length < 29) throw new Error('Invalid vault');
  const cipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
  cipher.setAAD(context);
  cipher.setAuthTag(data.subarray(12, 28));
  const plain = Buffer.concat([cipher.update(data.subarray(28)), cipher.final()]);
  try {
    return JSON.parse(plain.toString('utf8'));
  } finally {
    plain.fill(0);
  }
}

function rotate(state: Secrets): PublicRecord {
  const pair = generateKeyPairSync('ed25519');
  const id = createHash('sha256').update(pair.publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const record = { id, publicKey, created: Date.now(), revoked: false };
  state.keys.push(record);
  state.privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  state.active = id;
  return record;
}

async function access<T>(vault: Vault, action: (state: Secrets) => Promise<T> | T, init = false, replacement?: Buffer): Promise<T> {
  const directory = assertSafeDirectory(vault.directory);
  const path = join(directory, 'vault.sqlite');
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat && !stat.isFile()) throw new Error('Invalid vault path');
  if (!stat && !init) throw new Error('Vault not initialized');
  const key = Buffer.from(await vault.masterKey());
  if (key.length !== 32) throw new Error('Vault requires a 32-byte master key');
  const db = new DatabaseSync(path);
  try {
    db.exec('BEGIN IMMEDIATE');
    db.exec('CREATE TABLE IF NOT EXISTS vault (id INTEGER PRIMARY KEY, data BLOB NOT NULL)');
    const row = db.prepare('SELECT data FROM vault WHERE id=1').get();
    if (row && init) throw new Error('Vault already initialized');
    if (replacement && timingSafeEqual(key, replacement)) throw new Error('Replacement master key must differ');
    if (!row && !init) throw new Error('Vault not initialized');
    const state = row ? decrypt(Buffer.from(row.data as Uint8Array), key) : { active: '', privateKey: '', keys: [] };
    const before = JSON.stringify(state);
    const result = await action(state);
    if (replacement || JSON.stringify(state) !== before) {
      db.prepare('INSERT OR REPLACE INTO vault VALUES (1, ?)').run(encrypt(state, replacement ?? key));
    }
    db.exec('COMMIT');
    return result;
  } finally {
    key.fill(0);
    db.close();
  }
}

export async function rekeyVault(vault: Vault, next: Vault['masterKey']) {
  if (existsSync(join(assertSafeDirectory(vault.directory),'master.dpapi'))) throw new Error('Rewrap would invalidate the DPAPI binding');
  const replacement = Buffer.from(await next());
  try {
    if (replacement.length !== 32) throw new Error('Vault requires a 32-byte master key');
    return await access(vault, state => ({ active: state.active }), false, replacement);
  } finally {
    replacement.fill(0);
  }
}

export const initializeVault = (vault: Vault) => access(vault, rotate, true);
export const rotateKey = (vault: Vault) => access(vault, rotate);
export const listKeys = (vault: Vault) => access(vault, ({ active, keys }) => ({ active, keys }));

function trusted(state: Secrets, id: string) {
  const record = state.keys.find(key => key.id === id);
  if (!record || record.revoked) throw new Error('Unknown or revoked key');
  return record;
}

export function revokeKey(vault: Vault, id: string) {
  return access(vault, state => {
    const key = trusted(state, id);
    key.revoked = true;
    if (id === state.active) rotate(state);
    return { active: state.active, revoked: id };
  });
}

export function verifyManaged(vault: Vault, output: string, id: string) {
  const directory = assertSafeDirectory(output);
  if (containsPath(directory, assertSafeDirectory(vault.directory))) throw new Error('Vault must be external');
  return access(vault, async state => {
    const { files } = await verifyWithKey(directory, createPublicKey(trusted(state, id).publicKey));
    return { files, id };
  });
}

export function buildManaged(vault: Vault, options: Omit<BuildOptions, 'signingKey'>) {
  const input = resolve(options.input);
  const directory = assertSafeDirectory(vault.directory);
  if (containsPath(input, directory) || containsPath(input + '.unpacked', directory)) throw new Error('Vault must be external');
  return access(vault, async state => {
    const key = trusted(state, state.active);
    const selected = await managedPlan(state, options);
    if (options.planId !== selected.planId) throw new Error('Managed preview is stale');
    const result = await buildInternal({ ...options, planId: selected.rawId, profile: selected.profile, expectedPolicyHash: selected.policyHash, signingKey: createPrivateKey(state.privateKey) }, false);
    return { ...result, id: key.id };
  });
}

export interface RotationPlan {
  policy: string;
  profiles: string[];
  intervalSeconds: number;
  eventPublicKey: string;
}

interface Runtime {
  instance: string;
  generation: number;
  policyHash: string;
  profiles: string[];
  intervalSeconds: number;
  eventKey: string;
  nextAt: number;
  token: string;
}

const sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');

function runtime(state: Secrets) {
  if (!state.mtd) throw new Error('MTD not configured');
  return state.mtd;
}

function status(state: Secrets) {
  const { instance, generation, nextAt, profiles, policyHash } = runtime(state);
  return { instance, generation, nextAt, policyHash, profile: profiles[generation % profiles.length], keyId: state.active };
}

export function configureRotation(vault: Vault, plan: RotationPlan) {
  return access(vault, state => {
    if (state.mtd) throw new Error('MTD already configured');
    const { intervalSeconds, profiles } = plan;
    if (!Number.isSafeInteger(intervalSeconds) || intervalSeconds < 1 || intervalSeconds > 31536000 ||
        !Array.isArray(profiles) || !profiles.length || profiles.length > 64 ||
        profiles.some(name => typeof name !== 'string')) throw new Error('Invalid rotation plan');
    const bytes = readRegularFile(plan.policy, 1024 * 1024);
    for (const name of profiles) parsePolicy(bytes, name);
    const authority = loadPublicKey(plan.eventPublicKey, vault.directory);
    const eventKey = authority.export({ type: 'spki', format: 'pem' }).toString();
    if (state.keys.some(key => key.publicKey === eventKey)) throw new Error('Separate event authority required');
    state.mtd = {
      instance: randomBytes(16).toString('hex'), generation: 0,
      policyHash: sha256(bytes), profiles: [...profiles], intervalSeconds, eventKey,
      nextAt: Date.now() + intervalSeconds * 1000, token: randomBytes(32).toString('base64url'),
    };
    return status(state);
  });
}

export const rotationStatus = (vault: Vault) => access(vault, status);

export interface SignedEvent {
  payload: string;
  signature: string;
}

function checkEvent(event: SignedEvent, config: Runtime, now: number, type = 'ifla.rotate.v1') {
  if (typeof event.payload !== 'string' || event.payload.length > 2048 ||
      typeof event.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(event.signature) ||
      !verifySignature(null, Buffer.from(event.payload), config.eventKey, Buffer.from(event.signature, 'base64'))) {
    throw new Error('Invalid event signature');
  }
  const data = JSON.parse(event.payload);
  if (data?.type !== type || data.instance !== config.instance ||
      data.generation !== config.generation || !Number.isSafeInteger(data.issuedAt) ||
      data.issuedAt > now || now - data.issuedAt > 300000) {
    throw new Error('Stale or unrelated event');
  }
  return data;
}

function advance(state: Secrets, now: number) {
  const config = runtime(state);
  rotate(state);
  config.generation += 1;
  config.nextAt = now + config.intervalSeconds * 1000;
  config.token = randomBytes(32).toString('base64url');
}

export function signPolicyChange(policy: string, instance: string, generation: number, signingKey: string): SignedEvent {
  if (!/^[a-f0-9]{32}$/.test(instance) || !Number.isSafeInteger(generation) || generation < 0) throw new Error('Invalid policy target');
  const bytes = readRegularFile(policy,1024*1024);
  if (!parsePolicy(bytes).profile) throw new Error('Policy v2 required');
  const key = createPrivateKey(readRegularFile(signingKey,65536));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Ed25519 authority required');
  const payload = JSON.stringify({ type:'ifla.policy.v1',instance,generation,issuedAt:Date.now(),policyHash:sha256(bytes) });
  return { payload, signature:sign(null,Buffer.from(payload),key).toString('base64') };
}

export function applyPolicyChange(vault: Vault, policy: string, event: SignedEvent) {
  return access(vault,state=>{
    const config = runtime(state);
    const now = Date.now();
    const data = checkEvent(event,config,now,'ifla.policy.v1');
    const bytes = readRegularFile(policy,1024*1024);
    if (sha256(bytes) !== data.policyHash || config.policyHash === data.policyHash) throw new Error('Changed policy required or digest mismatch');
    for (const name of config.profiles) parsePolicy(bytes,name);
    config.policyHash = data.policyHash;
    advance(state,now);
    return status(state);
  });
}

export function tick(vault: Vault, event?: SignedEvent) {
  return access(vault, state => {
    const config = runtime(state);
    const now = Date.now();
    if (event !== undefined) checkEvent(event, config, now);
    else if (now < config.nextAt) return { ...status(state), changed: false };
    advance(state,now);
    return { ...status(state), changed: true };
  });
}

// A trusted server retrieves the credential. Never include it in status or CLI output.
export function accessToken(vault: Vault) {
  return access(vault, state => {
    const config = runtime(state);
    if (Date.now() >= config.nextAt) throw new Error('Rotation due');
    return config.token;
  });
}

export function authorize(vault: Vault, token: string) {
  return access(vault, state => {
    const config = runtime(state);
    return Date.now() < config.nextAt && typeof token === 'string' && /^[A-Za-z0-9_-]{43}$/.test(token) &&
      timingSafeEqual(Buffer.from(token), Buffer.from(config.token));
  });
}

async function managedPlan(state: Secrets, options: PreviewOptions) {
  const config = state.mtd;
  const profile = config ? status(state).profile : options.profile;
  if (config && options.profile !== undefined && options.profile !== profile) throw new Error('Profile differs from active MTD profile');
  if (config && Date.now() >= config.nextAt) throw new Error('Rotation due');
  const policyHash = config?.policyHash;
  const report = await preview({ ...options, profile, expectedPolicyHash: policyHash });
  const planId = config ? sha256(JSON.stringify([report.planId, config.instance, config.generation, state.active])) : report.planId;
  return { ...report, planId, rawId: report.planId, profile, policyHash };
}

export function previewManaged(vault: Vault, options: PreviewOptions) {
  return access(vault, async state => {
    const { rawId, policyHash, ...report } = await managedPlan(state, options);
    return report;
  });
}

export async function watchRotation(vault: Vault, options: {
  signal: AbortSignal;
  onChange?: (report: Awaited<ReturnType<typeof tick>>) => void | Promise<void>;
}) {
  const {signal} = options;
  while (!signal.aborted) {
    let report;
    try { report = await tick(vault); }
    catch (e) {
      if ((e as {errcode?:number}).errcode !== 5) throw e;
    }
    if (report?.changed) await options.onChange?.(report);
    if (signal.aborted) return;
    const wait = report ? Math.min(30000,Math.max(50,report.nextAt-Date.now())) : 500;
    try { await sleep(wait,undefined,{signal}); }
    catch (e) { if (!signal.aborted) throw e; }
  }
}
