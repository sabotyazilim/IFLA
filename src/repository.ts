import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { canonicalize } from '@tufjs/canonical-json';
import { Key, Metadata, MetadataKind, MetaFile, Root, Signature, Snapshot, TargetFile, Targets, Timestamp } from '@tufjs/models';
import { assertSafeOutputPath, hashRegularFile, readRegularFile } from './core-fs.js';
import { authenticateManifest, loadPublicKey, verify } from './core.js';

const digest = (data: Buffer | string) => createHash('sha256').update(data).digest('hex');
const specVersion = '1.0.31';

function signer(path: string) {
  const privateKey = createPrivateKey(readRegularFile(path, 65536));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Expected Ed25519 update key');
  const publicKey = createPublicKey(privateKey).export({ format: 'jwk' });
  const raw = Buffer.from(publicKey.x!, 'base64url').toString('hex');
  const json = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: raw } };
  const keyID = digest(canonicalize(json));
  return {
    key: Key.fromJSON(keyID, json),
    encode(signed: Root | Timestamp | Snapshot | Targets) {
      const metadata = new Metadata(signed);
      metadata.sign(data => new Signature({ keyID, sig: sign(null, data, privateKey).toString('hex') }));
      return Buffer.from(JSON.stringify(metadata.toJSON()));
    },
  };
}

export interface RepositoryOptions {
  output: string;
  publicKey: string;
  repository: string;
  updateKey: string;
  version: number;
  expires: string;
  rootKey?: string;
  trustedRoot?: string;
}

/** Build a fresh immutable TUF snapshot. Only the first snapshot needs the offline key. */
export async function createRepository(options: RepositoryOptions) {
  const { version, output, publicKey } = options;
  const expires = new Date(options.expires).toISOString();
  if (!Number.isSafeInteger(version) || version < 1 || Date.parse(expires) <= Date.now()) {
    throw new Error('Expected a positive release version and a future expiration');
  }
  if (!!options.rootKey === !!options.trustedRoot) throw new Error('Provide either rootKey or trustedRoot');
  const destination = assertSafeOutputPath(output, options.repository);
  const secretHashes = new Set([options.rootKey, options.updateKey]
    .filter((path): path is string => !!path)
    .map(path => digest(readRegularFile(path, 65536))));
  const online = signer(options.updateKey);
  let rootBytes: Buffer;
  if (options.rootKey) {
    const offline = signer(options.rootKey);
    if (offline.key.keyID === online.key.keyID) throw new Error('Use separate root and update keys');
    const root = new Root({ version: 1, specVersion, consistentSnapshot: false,
      expires: new Date(Date.now() + 365 * 86400000).toISOString() });
    root.addKey(offline.key, 'root');
    for (const role of ['targets', 'snapshot', 'timestamp']) root.addKey(online.key, role);
    rootBytes = offline.encode(root);
  } else {
    rootBytes = readRegularFile(options.trustedRoot!, 512000);
  }
  const root = Metadata.fromJSON(MetadataKind.Root, JSON.parse(rootBytes.toString()));
  root.verifyDelegate('root', root);
  if (root.signed.consistentSnapshot || Date.parse(root.signed.expires) < Date.parse(expires)) {
    throw new Error('Incompatible root metadata or release expiration beyond root lifetime');
  }
  await verify({ output, publicKey });
  const stage = await mkdtemp(join(dirname(destination), '.ifla-repository-'));
  try {
    const metadataDir = join(stage, 'metadata');
    const targetsDir = join(stage, 'targets');
    await mkdir(metadataDir);
    await mkdir(targetsDir);
    await writeFile(join(metadataDir, 'root.json'), rootBytes);
    const common = { version, expires, specVersion };
    const targets = new Targets(common);
    async function add(path: string, source: string, expected?: string) {
      const dest = join(targetsDir, path);
      await copyFile(source, dest);
      const { size, sha256 } = await hashRegularFile(dest);
      if (expected && expected !== sha256) throw new Error('Source changed during publication');
      targets.addTarget(new TargetFile({ path, length: size, hashes: { sha256 },
        unrecognizedFields: { custom: { version } } }));
    }
    await add('manifest.json', join(output, 'manifest.json'));
    await add('manifest.sig', join(output, 'manifest.sig'));
    const manifest = authenticateManifest(readRegularFile(join(targetsDir, 'manifest.json'), 16 * 1024 * 1024),
      readRegularFile(join(targetsDir, 'manifest.sig'), 64), loadPublicKey(publicKey, output));
    for (const file of manifest.files) {
      if (secretHashes.has(file.sha256)) throw new Error('Update signing key found in application');
      if (!targets.targets[file.sha256]) await add(file.sha256, join(output, 'app', file.path), file.sha256);
    }
    async function writeMetadata(signed: Targets | Snapshot | Timestamp) {
      const bytes = online.encode(signed);
      const parsed = JSON.parse(bytes.toString());
      const metadata = signed.type === 'targets' ? Metadata.fromJSON(MetadataKind.Targets, parsed)
        : signed.type === 'snapshot' ? Metadata.fromJSON(MetadataKind.Snapshot, parsed)
        : Metadata.fromJSON(MetadataKind.Timestamp, parsed);
      root.verifyDelegate(signed.type, metadata);
      if (bytes.length > 5000000) throw new Error('TUF metadata exceeds client limit');
      await writeFile(join(metadataDir, signed.type + '.json'), bytes);
      return new MetaFile({ version, length: bytes.length, hashes: { sha256: digest(bytes) } });
    }
    const targetMeta = await writeMetadata(targets);
    const snapshotMeta = await writeMetadata(new Snapshot({ ...common, meta: { 'targets.json': targetMeta } }));
    await writeMetadata(new Timestamp({ ...common, snapshotMeta }));
    assertSafeOutputPath(output, destination);
    await rename(stage, destination);
    return { repository: destination, version };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}
