import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import * as asar from '@electron/asar';
import electron from 'electron';
import { build, preview, previewPreparedAsar, verify } from '../dist/core.js';

const exec = promisify(execFile);

async function fixture(t) {
  const root = await fs.mkdtemp(join(tmpdir(), 'ifla-asar-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const inputDir = join(root, 'input');
  const input = join(root, 'input.asar');
  const out = join(root, 'output');
  const policy = join(root, 'policy.json');
  const signingKey = join(root, 'private.pem');
  const publicKey = join(root, 'public.pem');
  await fs.cp(resolve('examples/electron-app'), inputDir, { recursive: true });
  await fs.writeFile(join(inputDir, 'unpacked.txt'), 'unpacked content');
  await asar.createPackageWithOptions(inputDir, input, { unpack: '**/unpacked.txt' });
  await fs.writeFile(policy, JSON.stringify({ version: 1, remove: ['build-notes.txt'] }));
  const keys = generateKeyPairSync('ed25519');
  await fs.writeFile(signingKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  await fs.writeFile(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  return { root, inputDir, input, out, policy, signingKey, publicKey };
}

async function protect(f) {
  const plan = await preview(f);
  await build({ ...f, planId: plan.planId });
  return join(f.out, 'app', 'app.asar');
}

test('ASAR transformation retains runnable packed and unpacked files and preserves the original', { timeout: 60000 }, async t => {
  const f = await fixture(t);
  const original = await fs.readFile(f.input);
  const originalSidecar = await fs.readFile(`${f.input}.unpacked/unpacked.txt`);
  const plan = await preview(f);
  assert.deepEqual(plan.remove, ['build-notes.txt']);
  const output = await protect(f);
  await verify({ output: f.out, publicKey: f.publicKey });
  const list = asar.listPackage(output).map(path => path.replaceAll('\\', '/'));
  assert.ok(list.some(path => path.endsWith('/index.html')));
  assert.ok(list.some(path => path.endsWith('/unpacked.txt')));
  assert.ok(!list.some(path => path.endsWith('/build-notes.txt')));
  assert.equal((await fs.readFile(`${output}.unpacked/unpacked.txt`)).toString(), 'unpacked content');
  assert.deepEqual(await fs.readFile(f.input), original);
  assert.deepEqual(await fs.readFile(`${f.input}.unpacked/unpacked.txt`), originalSidecar);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'ELECTRON_RUN_AS_NODE'));
  const { stdout } = await exec(electron, [output], { cwd: f.root, env, timeout: 30000, windowsHide: true });
  assert.equal(stdout.trim(), 'IFLA_EXAMPLE:Electron application ready');
  await fs.appendFile(`${output}.unpacked/unpacked.txt`, 'tamper');
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey }));
});

test('ASAR policy checks packed and unpacked files including removed files', async t => {
  const f = await fixture(t);
  const hash = createHash('sha256').update('unpacked content').digest('hex');
  await fs.writeFile(f.policy, JSON.stringify({ version: 1, remove: ['build-notes.txt'], denyPaths: ['build-notes.txt'], denySha256: [hash] }));
  const plan = await preview(f);
  assert.deepEqual(plan.blocked.map(item => item.reason).sort(), ['denyPath', 'denySha256']);
  await assert.rejects(build({ ...f, planId: plan.planId }));
  await assert.rejects(fs.stat(f.out), { code: 'ENOENT' });
});

test('ASAR integrity detects packed and extra sidecar modifications', async t => {
  const f = await fixture(t);
  const output = await protect(f);
  await fs.writeFile(`${output}.unpacked/extra.txt`, 'extra');
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey }));
  await fs.unlink(`${output}.unpacked/extra.txt`);
  await fs.appendFile(output, 'tamper');
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey }));
});

test('release ASAR verification detects changes to its unpacked sidecar', async t => {
  const f = await fixture(t);
  const output = await protect(f);
  await verify({ output: f.out, publicKey: f.publicKey, asar: output });
  const release = join(f.root, 'release.asar');
  await fs.copyFile(output, release);
  await fs.cp(`${output}.unpacked`, `${release}.unpacked`, { recursive: true });
  await verify({ output: f.out, publicKey: f.publicKey, asar: release });
  await fs.appendFile(`${release}.unpacked/unpacked.txt`, 'tamper');
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey, asar: release }));
});

test('release ASAR verification rejects an ordinary directory wrapper', async t => {
  const f = await fixture(t);
  const plan = await preview({ input: f.inputDir, policy: f.policy });
  await build({ input: f.inputDir, policy: f.policy, out: f.out, signingKey: f.signingKey, planId: plan.planId });
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey, asar: f.input }));
});

test('prepared ASAR rejects a policy removal that is still present and malformed archives', async t => {
  const f = await fixture(t);
  await assert.rejects(previewPreparedAsar({ input: f.input, policy: f.policy }));
  await fs.writeFile(f.input, Buffer.from([1, 2, 3, 4, 5]));
  await assert.rejects(preview(f));
});

test('JavaScript comment gate protects originals, literals, license notices and embedded sources', async t => {
  const f = await fixture(t);
  const path = join(f.inputDir, 'renderer.js');
  const secret = 'DEMO_INTERNAL_COST_817';
  const code = ['// ' + secret, 'const s = "// private sample";', 'const url = /https?:\\/\\//;',
    'const value = 1/* private note\n secret */+2;'].join('\n');
  await fs.writeFile(path, code);
  const input = join(f.root, 'review.asar');
  await asar.createPackage(f.inputDir, input);
  const blocked = await preview({ input, policy: f.policy });
  assert.equal(blocked.blocked[0].reason, 'sensitive-comment');
  assert.ok(!JSON.stringify(blocked).includes(secret));
  await assert.rejects(build({ ...f, input, planId: blocked.planId }), /blocks/);
  await fs.writeFile(f.policy, JSON.stringify({ version: 2, active: 'release', profiles: { release: { redactSensitiveComments: true } } }));
  for (const src of [input, f.inputDir]) {
    const out = src === input ? f.out : join(f.root, 'folder');
    const report = await preview({ input: src, policy: f.policy });
    assert.deepEqual(report.redacted, ['renderer.js']);
    await build({ ...f, input: src, out, planId: report.planId });
    await verify({ output: out, publicKey: f.publicKey });
    const cleaned = src === input ? asar.extractFile(join(out, 'app', 'app.asar'), 'renderer.js').toString()
      : await fs.readFile(join(out, 'app', 'renderer.js'), 'utf8');
    assert.ok(!cleaned.includes(secret) && !cleaned.includes('private note'));
    assert.ok(cleaned.includes('"// private sample"'));
    assert.equal(cleaned.split('\n').length, code.split('\n').length);
    assert.equal(await fs.readFile(path, 'utf8'), code);
  }
  for (const [source, reason] of [['/*! @license confidential */\nconst x=1;', 'sensitive-comment'], ['function {', 'unparsed-javascript']]) {
    await fs.writeFile(path, source);
    assert.equal((await preview({ input: f.inputDir, policy: f.policy })).blocked[0].reason, reason);
  }
  await fs.writeFile(path, code);
  await fs.writeFile(path + '.map', JSON.stringify({ version: 3, sourcesContent: [code] }));
  assert.equal((await preview({ input: f.inputDir, policy: f.policy })).blocked[0].reason, 'sensitive-map');
});
