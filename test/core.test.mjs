import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { preview, build, verify, integrityReport } from '../dist/core.js';

async function fixture(t) {
  const root = await fs.mkdtemp(join(tmpdir(), 'ifla-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const input = join(root, 'input');
  const policy = join(root, 'policy.json');
  const signingKey = join(root, 'private.pem');
  const publicKey = join(root, 'public.pem');
  const out = join(root, 'output');
  await fs.cp(resolve('examples/electron-app'), input, { recursive: true });
  await fs.writeFile(policy, JSON.stringify({ version: 1, remove: ['build-notes.txt'] }));
  const keys = generateKeyPairSync('ed25519');
  await fs.writeFile(signingKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  await fs.writeFile(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  const create = async () => {
    const plan = await preview({ input, policy });
    return build({ input, policy, planId: plan.planId, out, signingKey });
  };
  return { root, input, policy, signingKey, publicKey, out, create };
}

test('preview, CLI build and verification preserve the original and remove only selected files', async t => {
  const f = await fixture(t);
  const before = await fs.readFile(join(f.input, 'build-notes.txt'));
  const cli = resolve('dist/cli.js');
  const planned = JSON.parse(execFileSync(process.execPath, [cli, 'preview', f.input, '--policy', f.policy], { encoding: 'utf8' }));
  assert.deepEqual(planned.remove, ['build-notes.txt']);
  assert.deepEqual(planned.blocked, []);
  execFileSync(process.execPath, [cli, 'build', f.input, '--policy', f.policy, '--plan-id', planned.planId, '--out', f.out, '--signing-key', f.signingKey]);
  const result = JSON.parse(execFileSync(process.execPath, [cli, 'verify', f.out, '--public-key', f.publicKey], { encoding: 'utf8' }));
  assert.equal(result.files, planned.keep.length);
  assert.deepEqual(await fs.readFile(join(f.input, 'build-notes.txt')), before);
  assert.deepEqual((await fs.readdir(join(f.out, 'app'))).sort(), planned.keep.sort());
  for (const path of planned.keep) assert.deepEqual(await fs.readFile(join(f.out, 'app', path)), await fs.readFile(join(f.input, path)));
});

test('deny paths and hashes block release even when a file is listed for removal', async t => {
  const f = await fixture(t);
  const hash = createHash('sha256').update(await fs.readFile(join(f.input, 'build-notes.txt'))).digest('hex');
  await fs.writeFile(f.policy, JSON.stringify({ version: 1, remove: ['build-notes.txt'], denyPaths: ['build-notes.txt'], denySha256: [hash] }));
  const plan = await preview(f);
  assert.deepEqual(plan.blocked.map(item => item.reason).sort(), ['denyPath', 'denySha256']);
  await assert.rejects(build({ ...f, planId: plan.planId }));
  await assert.rejects(fs.stat(f.out), { code: 'ENOENT' });
  assert.throws(() => execFileSync(process.execPath, [resolve('dist/cli.js'), 'preview', f.input, '--policy', f.policy], { stdio: 'pipe' }), error => error.status !== 0 && JSON.parse(error.stdout.toString()).blocked.length === 2);
});

test('stale plans and invalid removal policies fail closed', async t => {
  const f = await fixture(t);
  const plan = await preview(f);
  await fs.appendFile(join(f.input, 'index.html'), 'changed');
  await assert.rejects(build({ ...f, planId: plan.planId }));
  const next = await preview(f);
  await fs.writeFile(f.policy, JSON.stringify({ version: 1, remove: [] }));
  await assert.rejects(build({ ...f, planId: next.planId }));
  await fs.writeFile(f.policy, JSON.stringify({ version: 1, remove: ['absent'] }));
  await assert.rejects(preview(f));
  await assert.rejects(fs.stat(f.out), { code: 'ENOENT' });
});

test('empty directories survive transformation and remain covered by verification', async t => {
  const f = await fixture(t);
  await fs.mkdir(join(f.input, 'empty'));
  await f.create();
  assert.ok((await fs.stat(join(f.out, 'app', 'empty'))).isDirectory());
  await verify({ output: f.out, publicKey: f.publicKey });
  await fs.rmdir(join(f.out, 'app', 'empty'));
  await assert.rejects(verify({ output: f.out, publicKey: f.publicKey }));
});

test('a policy cannot use null in place of a list', async t => {
  const f = await fixture(t);
  await fs.writeFile(f.policy, JSON.stringify({ version: 1, remove: null }));
  await assert.rejects(preview(f));
});

test('verification requires a public key outside the output', async t => {
  const f = await fixture(t);
  await fs.copyFile(f.publicKey, join(f.input, 'public.pem'));
  await f.create();
  await verify({ output: f.out, publicKey: f.publicKey });
  await assert.rejects(verify({ output: f.out, publicKey: f.signingKey }));
  const embeddedKey = join(f.out, 'app', 'public.pem');
  await assert.rejects(verify({ output: f.out, publicKey: embeddedKey }), /Public key must be outside output/);
});

for (const mutation of ['modify', 'add', 'delete', 'manifest', 'signature', 'wrong key']) {
  test(`verification rejects ${mutation}`, async t => {
    const f = await fixture(t);
    await f.create();
    if (mutation === 'modify') await fs.appendFile(join(f.out, 'app', 'index.html'), 'changed');
    if (mutation === 'add') await fs.writeFile(join(f.out, 'app', 'extra.txt'), 'added');
    if (mutation === 'delete') await fs.unlink(join(f.out, 'app', 'index.html'));
    if (mutation === 'manifest') await fs.appendFile(join(f.out, 'manifest.json'), ' ');
    if (mutation === 'signature') await fs.writeFile(join(f.out, 'manifest.sig'), Buffer.alloc(64));
    if (mutation === 'wrong key') {
      const other = generateKeyPairSync('ed25519');
      await fs.writeFile(f.publicKey, other.publicKey.export({ format: 'pem', type: 'spki' }));
    }
    await assert.rejects(verify({ output: f.out, publicKey: f.publicKey }));
  });
}

test('a copy failure cleans the stage and never publishes it', async t => {
  const f = await fixture(t);
  const plan = await preview(f);
  execFileSync(process.execPath, ['--experimental-test-module-mocks', resolve('test/fail-copy.mjs'), f.input, f.policy, plan.planId, f.out, f.signingKey], { stdio: 'pipe' });
  await assert.rejects(fs.stat(f.out), { code: 'ENOENT' });
  assert.deepEqual((await fs.readdir(f.root)).filter(name => name.startsWith('.ifla-stage-') || name.endsWith('.ifla-lock')), []);
});

test('existing outputs are preserved and concurrent builds cannot both succeed', async t => {
  const f = await fixture(t);
  const plan = await preview(f);
  const results = await Promise.allSettled([build({ ...f, planId: plan.planId }), build({ ...f, planId: plan.planId })]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.filter(result => result.status === 'rejected').length, 1);
  assert.ok((await verify({ output: f.out, publicKey: f.publicKey })).files > 0);
  const manifest = await fs.readFile(join(f.out, 'manifest.json'));
  await assert.rejects(build({ ...f, planId: plan.planId }));
  assert.deepEqual(await fs.readFile(join(f.out, 'manifest.json')), manifest);
});

test('input and output paths cannot overlap', async t => {
  const f = await fixture(t);
  const plan = await preview(f);
  await assert.rejects(build({ ...f, out: join(f.input, 'out'), planId: plan.planId }));
  await assert.rejects(build({ ...f, out: f.input, planId: plan.planId }));
});

test('package links are rejected', async t => {
  const f = await fixture(t);
  const target = join(f.root, 'linked-directory');
  await fs.mkdir(target);
  await fs.symlink(target, join(f.input, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(preview(f));
});

test('signed coverage reports drift without trusting a forged manifest', async t => {
  const f = await fixture(t);
  await f.create();
  const options = { output: f.out, publicKey: f.publicKey };
  const clean = await integrityReport(options);
  assert.equal(clean.valid, true);
  assert.equal(clean.files.percent, 100);
  assert.equal(clean.bytes.percent, 100);
  const app = join(f.out, 'app');
  await fs.mkdir(join(app, 'extra-dir'));
  assert.equal((await integrityReport(options)).valid, false);
  await fs.writeFile(join(app, 'package.json'), '{}');
  await fs.unlink(join(app, 'index.html'));
  await fs.writeFile(join(app, 'extra'), 'extra');
  const report = await integrityReport(options);
  assert.equal(report.valid, false);
  assert.equal(report.files.total, clean.files.total + 1);
  assert.equal(report.files.verified, clean.files.verified - 2);
  assert.ok(report.bytes.percent < 100);
  assert.deepEqual(report.issues.map(i => i.kind).sort(), ['added', 'added-directory', 'changed', 'missing']);
  assert.throws(() => execFileSync(process.execPath, ['dist/cli.js', 'integrity', f.out, '--public-key', f.publicKey],
    { stdio: 'pipe' }), e => e.status === 2 && !JSON.parse(e.stdout).valid);
  await fs.appendFile(join(f.out, 'manifest.json'), ' ');
  await assert.rejects(integrityReport(options), /signature/);
});

test('agent checks the pinned signed output, then detects drift and rejects a bad signature', async t => {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js');
  const { agentConfig } = await import('ifla/mcp');
  const f = await fixture(t);
  await f.create();
  const { command, args } = JSON.parse(agentConfig('claude', { ...f, output: f.out })).mcpServers.ifla;
  const client = new Client({ name: 'ifla-coverage', version: '1' });
  t.after(() => client.close());
  await client.connect(new StdioClientTransport({ command, args }));
  const check = () => client.callTool({ name: 'ifla_lint_integrity_coverage', arguments: {} });
  assert.equal(JSON.parse((await check()).content[0].text).valid, true);
  await fs.writeFile(join(f.out, 'app', 'extra'), 'unexpected');
  assert.equal(JSON.parse((await check()).content[0].text).issues.items[0].kind, 'added');
  assert.equal((await client.callTool({ name: 'ifla_verify', arguments: {} })).isError, true);
  await fs.writeFile(join(f.out, 'manifest.sig'), 'invalid');
  const result = await check();
  assert.ok(result.isError);
  assert.ok(!result.content[0].text.includes(f.root));
});
