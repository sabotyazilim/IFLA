import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, cp, writeFile, rm, readFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { build as vite } from 'vite';
import webpack from 'webpack';
import { build as esbuild } from 'esbuild';
import electron from 'electron';
import builder from 'electron-builder';
import { verify } from 'ifla';
import { rollup } from 'rollup';
import { iflaRollup, iflaVite, iflaWebpack, iflaEsbuild, prepareElectronBuilder } from 'ifla/packagers';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'ifla-packager-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'app');
  const policy = join(root, 'policy.json');
  const signingKey = join(root, 'sign.pem');
  const publicKey = join(root, 'verify.pem');
  await cp(resolve('examples/electron-app'), input, { recursive: true });
  await cp(resolve('examples/policy.json'), policy);
  const keys = generateKeyPairSync('ed25519');
  await writeFile(signingKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  await writeFile(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  return { root, input, policy, signingKey, publicKey, out: join(root, 'signed') };
}

const compilers = {
  rollup: async (entry, dir, options) => {
    const bundle = await rollup({ input: entry, plugins: [iflaRollup(options)] });
    try {
      await bundle.write({ dir, format: 'cjs', entryFileNames: 'main.cjs' });
    } finally {
      await bundle.close();
    }
  },
  vite: (entry, dir, options) => vite({
    configFile: false, root: dirname(entry), logLevel: 'silent', plugins: [iflaVite(options)],
    build: { outDir: dir, emptyOutDir: false, lib: { entry, formats: ['cjs'], fileName: () => 'main.cjs' } },
  }),
  esbuild: (entry, dir, options) => esbuild({
    entryPoints: [entry], outdir: dir, outExtension: { '.js': '.cjs' },
    logLevel: 'silent', plugins: [iflaEsbuild(options)],
  }),
  webpack: (entry, dir, options) => new Promise((resolveBuild, reject) => {
    webpack({ entry, mode: 'production', target: 'node', output: { path: dir, filename: 'main.cjs' },
      plugins: [iflaWebpack(options)] }, (error, stats) => {
      if (error || stats.hasErrors()) reject(error ?? new Error(stats.toString()));
      else resolveBuild();
    });
  }),
};

for (const [name, compile] of Object.entries(compilers)) {
  test(name + ' signs emitted files and refuses blocked output', async t => {
    const f = await fixture(t);
    const entry = join(f.root, 'main.js');
    await writeFile(entry, 'console.log("bundled-by-ifla-test");');
    await rm(join(f.input, 'main.cjs'));
    const reports = [];
    await compile(entry, f.input, { ...f, onPreview: report => reports.push(report) });
    assert.equal(reports.length, 1);
    assert.deepEqual(reports[0].remove, ['build-notes.txt']);
    await verify({ output: f.out, publicKey: f.publicKey });
    assert.match(await readFile(join(f.out, 'app', 'main.cjs'), 'utf8'), /bundled-by-ifla-test/);
    await writeFile(f.policy, JSON.stringify({ version: 1, denyPaths: ['main.cjs'] }));
    const out = join(f.root, 'blocked');
    await assert.rejects(compile(entry, f.input, { ...f, out }), /Policy blocks release/);
    await assert.rejects(readFile(join(out, 'manifest.sig')), { code: 'ENOENT' });
  });
}

test('Electron Builder stages removals and signs final resources', { timeout: 120000 }, async t => {
  const f = await fixture(t);
  const output = join(f.root, 'builder-output');
  const attestation = join(f.root, 'builder-proof');
  const config = await prepareElectronBuilder({ ...f, attestation });
  const projectDir = join(f.root, 'project');
  await mkdir(projectDir);
  await writeFile(join(projectDir, 'package.json'), JSON.stringify({ name: 'ifla-fixture', version: '1.0.0' }));
  const platform = process.platform === 'win32' ? builder.Platform.WINDOWS : builder.Platform.LINUX;
  await builder.build({ projectDir, targets: platform.createTarget('dir'), config: {
    ...config, directories: { ...config.directories, output },
    electronDist: dirname(electron), electronVersion: '45.6.1', npmRebuild: false,
    win: { signAndEditExecutable: false },
  }, publish: 'never' });
  const asar = join(output, process.platform === 'win32' ? 'win-unpacked' : 'linux-unpacked', 'resources', 'app.asar');
  await verify({ output: attestation, publicKey: f.publicKey, asar });
  assert.ok(await readFile(join(f.input, 'build-notes.txt')));
});
