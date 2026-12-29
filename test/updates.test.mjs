import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { mkdtemp, mkdir, readFile, writeFile, cp, rm, readdir } from 'node:fs/promises';
import { once } from 'node:events';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import electron from 'electron';
import { build, preview } from 'ifla';
import { createRepository, installUpdate, currentRelease, rollback, releaseHistory } from 'ifla/updates';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'ifla-updates-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  async function keypair(name) {
    const pair = generateKeyPairSync('ed25519');
    const path = join(root, name + '.pem');
    await writeFile(path, pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
    await writeFile(path + '.pub', pair.publicKey.export({ format: 'pem', type: 'spki' }));
    return path;
  }
  const rootKey = await keypair('root');
  const updateKey = await keypair('update');
  const signingKey = await keypair('package');
  const publicKey = signingKey + '.pub';
  const store = join(root, 'client');
  await mkdir(store);
  const policy = resolve('examples/policy.json');
  const input = join(root, 'input');
  await cp(resolve('examples/electron-app'), input, { recursive: true });
  await mkdir(join(input, 'empty'));
  let repository;
  const trustedRoot = join(root, 'bootstrap.json');
  async function publish(version, lifetime = 86400000) {
    await writeFile(join(input, 'version.txt'), String(version));
    const output = join(root, 'package-' + version);
    const { planId } = await preview({ input, policy });
    await build({ input, policy, planId, signingKey, out: output });
    repository = join(root, 'repo-' + version);
    await createRepository({ output, publicKey, updateKey, version, repository,
      expires: new Date(Date.now() + lifetime).toISOString(),
      ...(version === 1 ? { rootKey } : { trustedRoot }) });
    if (version === 1) await cp(join(repository, 'metadata/root.json'), trustedRoot);
    return repository;
  }
  const server = createServer(async (req, res) => {
    try {
      const bytes = await readFile(join(repository, req.url));
      res.writeHead(200, { 'Content-Length': bytes.length }).end(bytes);
    } catch { res.writeHead(404).end(); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const options = { publicKey, store, trustedRoot, baseUrl: 'http://127.0.0.1:' + server.address().port,
    healthCheck: async ({output, version}) => await readFile(join(output, 'app/version.txt'), 'utf8') === String(version) };
  return { options, publish, serve: path => { repository = path; } };
}

test('a terminated installer leaves the last verified version active and releases its lock', async t => {
  const { options, publish } = await fixture(t);
  await publish(1);
  const first = await installUpdate(options);
  await publish(2);
  const script = `import { installUpdate } from 'ifla/updates';
    await installUpdate({ ...JSON.parse(process.argv[1]), healthCheck: async () => process.exit(37) });`;
  await assert.rejects(promisify(execFile)(process.execPath,
    ['--input-type=module', '-e', script, JSON.stringify(options)]), { code: 37 });
  assert.deepEqual(await currentRelease(options), first);
  assert.equal((await installUpdate(options)).version, 2);
});

test('an updated app passes a real Electron check before activation', async t => {
  const { options, publish } = await fixture(t);
  await publish(1);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'ELECTRON_RUN_AS_NODE'));
  const installed = await installUpdate({ ...options, healthCheck: async ({ output }) => {
    const { stdout } = await promisify(execFile)(electron, [join(output, 'app')], { env, windowsHide: true, timeout: 30000 });
    return stdout.trim() === 'IFLA_EXAMPLE:Electron application ready';
  } });
  const { stdout } = await promisify(execFile)(process.execPath,
    [resolve('dist/cli.js'), 'current', options.store, '--public-key', options.publicKey]);
  assert.deepEqual(JSON.parse(stdout), installed);
});

test('TUF activation is atomic, supports offline rollback and rejects replay', async t => {
  const { options, publish, serve } = await fixture(t);
  const first = await publish(1);
  const a = await installUpdate(options);
  assert.equal(a.version, 1);
  const second = await publish(2);
  await assert.rejects(installUpdate({ ...options, healthCheck: async () => false }), /health check/);
  assert.deepEqual(await currentRelease(options), a);
  const b = await installUpdate(options);
  assert.equal(b.version, 2);
  assert.deepEqual(await currentRelease(options), b);
  await writeFile(join(b.output, 'app/version.txt'), 'tampered');
  await assert.rejects(currentRelease(options), /match manifest/);
  assert.deepEqual(await rollback(options), a);
  await assert.rejects(installUpdate(options), /newer/);
  serve(first);
  await assert.rejects(installUpdate(options));
  serve(second);
  await assert.rejects(rollback(options));
  assert.deepEqual(await currentRelease(options), a);
});

test('corrupted target and invalid metadata cannot replace the healthy installation', async t => {
  const { options, publish } = await fixture(t);
  await publish(1);
  const first = await installUpdate(options);
  const second = await publish(2);
  const sig = join(second, 'targets/manifest.sig');
  await writeFile(sig, Buffer.alloc(64));
  await assert.rejects(installUpdate(options));
  assert.deepEqual(await currentRelease(options), first);
  const third = await publish(3);
  const path = join(third, 'metadata/timestamp.json');
  const metadata = JSON.parse(await readFile(path, 'utf8'));
  metadata.signed.version = 99;
  await writeFile(path, JSON.stringify(metadata));
  await assert.rejects(installUpdate(options));
  assert.deepEqual(await currentRelease(options), first);
  assert.equal((await readdir(options.store)).filter(name => name.startsWith('release-')).length, 1);
});

test('expired TUF metadata and an untrusted application key prevent activation', async t => {
  const { options, publish } = await fixture(t);
  await publish(1, 1000);
  await new Promise(done => setTimeout(done, 1100));
  await assert.rejects(installUpdate(options), /expir/i);
  await publish(2);
  await assert.rejects(installUpdate({ ...options, publicKey: join(options.store, '..', 'root.pem.pub') }), /signature/i);
  await assert.rejects(currentRelease(options), /No installed/);
});

test('health checks cannot alter the verified candidate and concurrent installs serialize', async t => {
  const { options, publish } = await fixture(t);
  await publish(1);
  await assert.rejects(installUpdate({ ...options, healthCheck: async ({output}) => {
    await writeFile(join(output, 'app/main.cjs'), 'modified');
    return true;
  } }), /match manifest/);
  const results = await Promise.allSettled([installUpdate(options), installUpdate(options)]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal((await currentRelease(options)).version, 1);
});

test('multi-generation recovery skips a damaged version only on explicit selection', async t => {
  const { options, publish } = await fixture(t);
  const releases = [];
  for (const version of [1, 2, 3]) {
    await publish(version);
    releases.push(await installUpdate(options));
  }
  const history = { active: 3, highest: 3, previous: [2, 1] };
  assert.deepEqual(await releaseHistory(options), history);
  await writeFile(join(releases[1].output, 'manifest.sig'), 'damaged');
  await assert.rejects(rollback(options));
  await assert.rejects(rollback({ ...options, version: 99 }));
  assert.deepEqual(await releaseHistory(options), history);
  assert.deepEqual(await rollback({ ...options, version: 1 }), releases[0]);
  assert.deepEqual(await releaseHistory(options), { active: 1, highest: 3, previous: [] });
  await assert.rejects(installUpdate(options), /newer/);
});

test('local repository serves signed updates and rejects non-public files and linked targets',async t=>{
  const {serveRepository}=await import('ifla/updates');
  const {link}=await import('node:fs/promises');
  const {options,publish}=await fixture(t);
  const repo=await publish(1);
  const server=await serveRepository(repo);
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const baseUrl='http://127.0.0.1:'+server.address().port;
  const request=(path,method='GET')=>fetch(baseUrl+path,{method});
  assert.equal((await request('/metadata/root.json','HEAD')).status,200);
  assert.equal((await request('/metadata/root.json','PUT')).status,405);
  await writeFile(join(repo,'targets','secret.pem'),'private');
  for(const path of ['/targets/secret.pem','/metadata/root.json?x','/targets/%2Fsecret.pem','/'])
    assert.equal((await request(path)).status,404);
  const name='e'.repeat(64);
  await link(join(repo,'targets','secret.pem'),join(repo,'targets',name));
  assert.equal((await request('/targets/'+name)).status,404);
  const installed=await installUpdate({...options,baseUrl});
  assert.equal(installed.version,1);
});
