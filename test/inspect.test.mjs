import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createPackage } from '@electron/asar';
import { inspectRelease, discover, initPolicy, doctor, preview } from 'ifla';

test('directory and ASAR exposure scans flag inline and external maps without disclosing source', async t => {
  const root = await mkdtemp(join(tmpdir(), 'ifla-inspect-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'app');
  const archive = join(root, 'app.asar');
  await mkdir(input);
  const map = JSON.stringify({ version: 3, sourcesContent: ['SYNTHETIC_PRIVATE_VALUE'] });
  await writeFile(join(input, 'main.js.map'), map);
  await writeFile(join(input, 'main.js'), '//# sourceMappingURL=data:application/json;base64,' + Buffer.from(map).toString('base64'));
  await writeFile(join(input, 'key.pem'), '-----BEGIN PRIVATE KEY-----');
  await writeFile(join(input, 'main.pdb'), 'test');
  await writeFile(join(input, '.env'), 'SYNTHETIC_PRIVATE_VALUE');
  await createPackage(input, archive);
  for (const target of [input, archive]) {
    const report = await inspectRelease(target);
    assert.equal(report.files.length, 5);
    assert.deepEqual(report.findings.map(x => x.kind).sort(), [
      'debug-symbols', 'embedded-source', 'embedded-source', 'environment', 'mapping-url', 'private-key', 'sensitive-map', 'sensitive-map', 'source-map',
    ]);
    assert.ok(!JSON.stringify(report).includes('SYNTHETIC_PRIVATE_VALUE'));
  }
});

test('discovery pages, exclusive policy init and plaintext checks for directories and ASAR', async t => {
  const root = await mkdtemp(join(tmpdir(), 'ifla-project-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const app = join(root, 'app');
  await mkdir(app);
  await writeFile(join(app, 'package.json'), JSON.stringify({ main: 'main.js' }));
  await writeFile(join(app, 'main.js'), 'const password = process.env.PASSWORD;');
  await writeFile(join(app, 'config.yaml'), 'client_secret: "SYNTHETIC_PRIVATE_VALUE"');
  const archive = join(root, 'release.asar');
  await createPackage(app, archive);
  assert.deepEqual(await discover(root, 1, 1), { total: 2, candidates: ['release.asar'] });
  await assert.rejects(discover(root, -1));
  const policy = join(root, 'policy.json');
  await initPolicy(policy);
  await assert.rejects(initPolicy(policy), /EEXIST/);
  assert.equal(doctor(policy).contentScan, true);
  for (const input of [app, archive]) {
    const plan = await preview({ input, policy });
    assert.deepEqual(plan.blocked, [{ path: 'config.yaml', reason: 'plaintext-secret' }]);
    assert.ok(!JSON.stringify(plan).includes('SYNTHETIC_PRIVATE_VALUE'));
  }
});
