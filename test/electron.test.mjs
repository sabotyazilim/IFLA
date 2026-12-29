import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import electron from 'electron';
import { preview, build, verify } from '../dist/core.js';

const exec = promisify(execFile);

test('original and transformed applications run in real Electron', { timeout: 60000 }, async t => {
  const root = await fs.mkdtemp(join(tmpdir(), 'ifla-electron-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const input = join(root, 'input');
  const output = join(root, 'output');
  const policy = join(root, 'policy.json');
  const signingKey = join(root, 'private.pem');
  const publicKey = join(root, 'public.pem');
  await fs.cp(resolve('examples/electron-app'), input, { recursive: true });
  await fs.writeFile(policy, JSON.stringify({ version: 1, remove: ['build-notes.txt'] }));
  const keys = generateKeyPairSync('ed25519');
  await fs.writeFile(signingKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  await fs.writeFile(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  const run = async app => {
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'ELECTRON_RUN_AS_NODE'));
    const { stdout } = await exec(electron, [app], { cwd: app, timeout: 30000, env, windowsHide: true });
    return stdout.trim();
  };
  const before = await run(input);
  const plan = await preview({ input, policy });
  await build({ input, policy, planId: plan.planId, out: output, signingKey });
  await verify({ output, publicKey });
  const after = await run(join(output, 'app'));
  assert.equal(before, 'IFLA_EXAMPLE:Electron application ready');
  assert.equal(after, before);
  assert.ok(await fs.stat(join(input, 'build-notes.txt')));
  await assert.rejects(fs.stat(join(output, 'app', 'build-notes.txt')), { code: 'ENOENT' });
});

test('runtime verifies real directory and ASAR launches and stops a modified live app', { timeout: 45000 }, async t => {
  const { runVerified } = await import('ifla');
  const { createPackage } = await import('@electron/asar');
  const root = await fs.mkdtemp(join(tmpdir(), 'ifla-live-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const input = join(root, 'src');
  await fs.cp(resolve('examples/electron-app'), input, { recursive: true });
  const keys = generateKeyPairSync('ed25519');
  const publicKey = join(root, 'key.pub');
  const signingKey = join(root, 'key.pem');
  await fs.writeFile(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  await fs.writeFile(signingKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  const policy = resolve('examples/policy.json');
  const make = async (input, name) => {
    const out = join(root, name);
    const { planId } = await preview({ input, policy });
    await build({ input, policy, signingKey, out, planId });
    return { output: out, publicKey, electron, intervalMs: 60, stdio: 'ignore' };
  };
  const archive = join(root, 'app.asar');
  await createPackage(input, archive);
  for (const [path, name] of [[input,'plain'], [archive,'packed']]) {
    const run = await runVerified(await make(path, name));
    assert.ok(run.checks >= 2);
  }
  const original = await make(input, 'first');
  await fs.appendFile(join(input, 'index.html'), '<!-- signed replacement -->');
  const replacement = await make(input, 'replacement');
  const { renameSync } = await import('node:fs');
  await assert.rejects(runVerified({ ...original, onReady() {
    renameSync(original.output, join(root, 'old'));
    renameSync(replacement.output, original.output);
  } }), /Signed release changed/);
  const marker = join(root, 'started');
  await fs.writeFile(join(input, 'main.cjs'), "require('electron').app.whenReady().then(() => { require('fs').writeFileSync(" +
    JSON.stringify(marker) + ", 'ready'); setTimeout(() => require('electron').app.exit(0), 20000); });");
  const config = await make(input, 'live');
  const abort = new AbortController();
  t.after(() => abort.abort());
  const result = runVerified({ ...config, signal: abort.signal }).catch(e => e);
  for (let i = 0; i < 200; i++) {
    if (await fs.stat(marker).catch(() => false)) break;
    await new Promise(r => setTimeout(r, 50));
  }
  assert.equal(await fs.readFile(marker, 'utf8'), 'ready');
  await fs.appendFile(join(config.output, 'app', 'index.html'), 'tamper');
  const error = await result;
  assert.match(error.message, /match manifest/);
  let launched = false;
  await assert.rejects(runVerified({ ...config, onReady: () => { launched = true; } }), /match manifest/);
  assert.equal(launched, false);
});
