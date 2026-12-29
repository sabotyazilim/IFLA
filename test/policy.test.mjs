import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, cp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createPackage } from '@electron/asar';
import { preview, build } from 'ifla';

test('profiles bind plans, enforce findings across ASAR and emit safe SARIF', async t => {
  const root = await mkdtemp(join(tmpdir(), 'ifla-policy-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'app');
  const policy = resolve('examples/profiles.json');
  await cp(resolve('examples/electron-app'), input, { recursive: true });
  await writeFile(join(input, 'hidden.pem'), '-----BEGIN PRIVATE KEY-----secret-text');
  const archive = join(root, 'app.asar');
  await createPackage(input, archive);
  for (const source of [input, archive]) {
    const dev = await preview({ input: source, policy, profile: 'development' });
    assert.equal(dev.blocked.length, 0);
    const release = await preview({ input: source, policy });
    assert.deepEqual(release.blocked.map(x => x.reason), ['denyGlob', 'private-key']);
    await assert.rejects(build({ input: source, policy, planId: dev.planId }), /stale/);
    await assert.rejects(preview({ input: source, policy, profile: 'absent' }), /Unknown/);
  }
  const cli = spawnSync(process.execPath, ['dist/cli.js', 'lint', input, '--policy', policy, '--sarif'], { encoding: 'utf8' });
  assert.equal(cli.status, 2);
  assert.equal(JSON.parse(cli.stdout).runs[0].results.length, 2);
  assert.ok(!cli.stdout.includes('secret-text'));
});

test('custom comment rules cover inline scripts, handlers and encoded source maps without disclosing text', async t => {
  const root = await mkdtemp(join(tmpdir(), 'ifla-comments-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'app');
  await cp(resolve('examples/electron-app'), input, { recursive: true });
  const policy = join(root, 'policy.json');
  const terms = ['Orchid Budget'];
  const rules = { redactSensitiveComments: true, sensitiveCommentTerms: terms };
  const configure = () => writeFile(policy, JSON.stringify({ version: 2, active: 'release', profiles: { release: rules } }));
  await configure();
  const source = '/* ORCHID BUDGET */ const x = 1';
  const inline = Buffer.from(JSON.stringify({ version: 3, sections: [{ map: { sourcesContent: [source] } }] })).toString('base64');
  await writeFile(join(input,'code.mjs'), source);
  await writeFile(join(input,'page.html'), '<script type="module">' + source + '</script>');
  await writeFile(join(input,'event.html'), '<button onclick="/* Orchid Budget */ alert(1)">Hi</button>');
  await writeFile(join(input,'map.js'), '//# sourceMappingURL=data:application/json;base64,' + inline);
  await writeFile(join(input,'ok.html'), '<script>const test = "// Orchid Budget"</script>');
  const plan = await preview({ input, policy });
  assert.deepEqual(plan.redacted, ['code.mjs']);
  assert.deepEqual(plan.blocked, [
    { path: 'event.html', reason: 'sensitive-comment' },
    { path: 'map.js', reason: 'sensitive-map' },
    { path: 'page.html', reason: 'sensitive-comment' },
  ]);
  assert.doesNotMatch(JSON.stringify(plan), /orchid/i);
  terms.push(' ');
  await configure();
  await assert.rejects(preview({ input, policy }), /Invalid sensitive comment terms/);
});
