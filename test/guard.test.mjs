import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { tmpdir } from 'node:os';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { createPackage } from '@electron/asar';
import electron from 'electron';
import { preview, build, createIntegrityGuard } from 'ifla';

async function fixture(t, packed = false) {
  const dir = await mkdtemp(join(tmpdir(), 'ifla-guard-'));
  t.after(() => rm(dir,{ recursive: true, force: true }));
  let input = resolve('examples/electron-app');
  if (packed) {
    await createPackage(input,join(dir,'app.asar'));
    input = join(dir,'app.asar');
  }
  const policy = resolve('examples/policy.json');
  const output = join(dir,'output');
  const signingKey = join(dir,'key');
  const publicKey = join(dir,'public');
  const pair = generateKeyPairSync('ed25519');
  await writeFile(signingKey, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  await writeFile(publicKey, pair.publicKey.export({ type: 'spki', format: 'pem' }));
  const { planId } = await preview({ input, policy });
  await build({ input, policy, out: output, signingKey, planId });
  return { dir, output, publicKey };
}

test('guard permanently denies actions on drift, including after restoration', async t => {
  const f = await fixture(t);
  let violations = 0;
  const guard = await createIntegrityGuard({ ...f, onViolation: () => { violations++; } });
  t.after(guard.close);
  assert.equal(await guard.before(() => 3), 3);
  const path = join(f.output,'app','index.html');
  const original = await readFile(path);
  await writeFile(path, 'changed');
  const results = await Promise.allSettled([guard.check(),guard.check()]);
  assert.ok(results.every(r => r.status === 'rejected'));
  await writeFile(path,original);
  let called = false;
  await assert.rejects(guard.before(() => { called = true; }));
  assert.equal(called, false);
  assert.equal(violations,1);
});

test('Electron main guard checks physical ASAR even with virtual fs enabled', { timeout: 30000 }, async t => {
  const f = await fixture(t,true);
  const script = join(f.dir,'guard.cjs');
  await writeFile(script, `
    const { app } = require('electron');
    const fs = require('original-fs');
    app.whenReady().then(async () => {
      const { createIntegrityGuard } = await import(${JSON.stringify(pathToFileURL(resolve('dist/guard.js')).href)});
      const f = ${JSON.stringify(f)};
      const guard = await createIntegrityGuard({ ...f, intervalMs: 50,
        onViolation() { console.log('drift-detected'); app.exit(0); }
      });
      await guard.before(() => fs.appendFileSync(f.output + '/app/app.asar','x'));
      setTimeout(() => app.exit(2), 5000);
    }).catch(error => { console.error(error); app.exit(1); });`);
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  const result = await promisify(execFile)(electron, [script], { env, windowsHide: true, timeout: 20000 });
  assert.match(result.stdout,/drift-detected/);
});
