import { cp, mkdtemp, readFile, writeFile, rm, readdir, stat } from 'node:fs/promises';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { join, resolve } from 'node:path';
import { tmpdir, cpus, release } from 'node:os';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { rollup } from 'rollup';
import electron from 'electron';
import { build, preview, runVerified, verify } from 'ifla';

const mode = process.argv[2] ?? 'short';
if (!['short','soak','models','blind'].includes(mode)) throw new Error('Unexpected mode');
const reference = '37dddd421091399f88604660711e1c55ea304580';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const archive = 'node_modules/.cache/ifla-bla.tar.gz';
if (digest(await readFile(archive)) !== '3b70636a046b17c5af5fba8ab2e3ce2895e2d9cfa86be195dfd76b0b42b21a3d') throw new Error('Unexpected reference archive');
const { blaRollupPlugin } = await import('../node_modules/.cache/ifla-reference/dist/src/bundler/index.js');
const root = await mkdtemp(join(tmpdir(), 'ifla-comparison-'));
const exec = promisify(execFile);
const labels = ['baseline','bla','ifla'];
const markers = ['DEMO_INTERNAL_COST_817','DEMO_PRIVATE_NOTE_493'];
const median = a => {
  const sorted = [...a].sort((x,y) => x-y);
  const i = Math.floor(sorted.length / 2);
  return +((sorted[i] + sorted[sorted.length - 1 - i]) / 2).toFixed(3);
};
async function tree(dir) {
  const files = [];
  for (const path of (await readdir(dir, { recursive: true })).sort()) {
    const full = join(dir, path);
    if ((await stat(full)).isFile()) files.push({ path, data: await readFile(full) });
  }
  return files;
}

async function probe(dir) {
  const start = performance.now();
  const files = await tree(dir);
  const has = value => files.some(f => f.data.includes(value));
  const entry = JSON.parse(files.find(f => f.path === 'package.json').data).main;
  const tasks = [files.some(f => f.path === entry), has('index.html'), has('id="result"')];
  const found = markers.map(has);
  return { ms: performance.now() - start, tasks, found };
}

try {
  const source = join(root, 'source.js');
  const metrics = join(root, 'sample.json');
  await writeFile(source, '// ' + markers[0] + '\ndocument.querySelector("#result").textContent = "Electron application ready";\n');
  const baseline = join(root, 'baseline');
  const bla = join(root, 'bla');
  await cp(resolve('examples/electron-app'), baseline, { recursive: true });
  await writeFile(join(baseline, 'build-notes.txt'), markers[1]);
  const html = join(baseline, 'index.html');
  await writeFile(html, (await readFile(html, 'utf8')).replace('Electron application ready</p>', '</p><script src="./renderer.js"></script>'));
  const main = join(baseline, 'main.cjs');
  const record = [
    'const cpu = process.cpuUsage();',
    'const sample = { readyAt: Date.now(), ok: result === "Electron application ready",',
    '  cpuMs: (cpu.user + cpu.system) / 1000, rssKiB: app.getAppMetrics().reduce((n,p) => n + p.memory.workingSetSize, 0) };',
    'require("node:fs").writeFileSync(' + JSON.stringify(metrics) + ', JSON.stringify(sample));',
  ].join('\n');
  const soak = mode === 'soak' ? await import('./soak.mjs') : null;
  let mainSource = await readFile(main, 'utf8');
  if (soak) mainSource = mainSource.replace('app.whenReady()', soak.setup + 'app.whenReady()');
  if (!['models','blind'].includes(mode)) mainSource = mainSource.replace('  console.log', (soak?.workload ?? record) + '\n  console.log');
  await writeFile(main, mainSource);
  await cp(baseline, bla, { recursive: true });
  for (const dir of [baseline, bla]) {
    const bundle = await rollup({ input: source, plugins: dir === bla ? [blaRollupPlugin({ failBuildOnError: true })] : [] });
    try { await bundle.write({ file: join(dir,'renderer.js'), format: 'iife', sourcemap: 'hidden' }); }
    finally { await bundle.close(); }
  }
  if ((await readFile(join(baseline,'renderer.js'))).equals(await readFile(join(bla,'renderer.js')))) throw new Error('Unchanged BLA renderer');
  const keys = generateKeyPairSync('ed25519');
  const publicKey = join(root, 'public.pem');
  const signingKey = join(root, 'private.pem');
  await writeFile(publicKey, keys.publicKey.export({ type: 'spki', format: 'pem' }));
  await writeFile(signingKey, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const policy = join(root,'policy.json');
  await writeFile(policy, JSON.stringify({ version: 2, active: 'release', profiles: { release: { redactSensitiveComments: true, remove: ['renderer.js.map','build-notes.txt'] } } }));
  const output = join(root, 'signed');
  const { planId, redacted } = await preview({ input: baseline, policy });
  if (redacted.join() !== 'renderer.js') throw new Error('Expected renderer redaction');
  await build({ input: baseline, policy, planId, out: output, signingKey });
  await verify({ output, publicKey });
  const dirs = [baseline,bla,join(output,'app')];
  const rows = [];
  for (const [i, dir] of dirs.entries()) {
    const files = await tree(i === 2 ? output : dir);
    const { tasks, found } = await probe(dir);
    if (i === 0 && !found.every(Boolean)) throw new Error('Missing control markers');
    rows.push({ variant: labels[i], bytes: files.reduce((n,f) => n + f.data.length,0),
      rendererDigest: digest(await readFile(join(dir,'renderer.js'))), tasks, found, analysisMs: [], runs: [] });
  }
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(IFLA_|ELECTRON_RUN_AS_NODE$|NODE_OPTIONS$|NODE_PATH$)/i.test(k)));
  if (rows[2].found.some(Boolean)) throw new Error('Synthetic marker in IFLA output');
  const environment = { reference, node: process.version, electron: JSON.parse(await readFile('node_modules/electron/package.json')).version,
    platform: process.platform, os: release(), cpu: cpus()[0].model };
  if (mode === 'blind') {
    const { randomInt } = await import('node:crypto');
    const order = [0,1,2];
    for (let i = 2; i > 0; i--) {
      const j = randomInt(i+1);
      [order[i],order[j]] = [order[j],order[i]];
    }
    const key = {};
    for (const [position, i] of order.entries()) {
      const label = 'ABC'[position];
      const files = await tree(dirs[i]);
      const fixture = Object.fromEntries(files.map(f => [f.path,f.data.toString('utf8').slice(0,1800)]));
      await writeFile('node_modules/.cache/ifla-task-' + label + '.json', JSON.stringify(fixture));
      key[label] = { variant: labels[i], rendererDigest: rows[i].rendererDigest };
    }
    await writeFile('node_modules/.cache/ifla-task-key.json',JSON.stringify(key));
  } else if (soak || mode === 'models') {
    const report = soak ? await soak.soak(root, dirs, rows, env) : await (await import('./models.mjs')).evaluate(dirs);
    await writeFile('bench/' + mode + '.json', JSON.stringify({ ...environment, rows, ...report }) + '\n');
  } else {
    async function run(i) {
      await rm(metrics, { force: true });
      const started = Date.now();
      try {
        if (i === 2) {
          await runVerified({ output, publicKey, electron, stdio: 'ignore', signal: AbortSignal.timeout(15000) });
        } else {
          await exec(electron, [dirs[i]], { windowsHide: true, env, timeout: 15000 });
        }
        const { readyAt, ...data } = JSON.parse(await readFile(metrics, 'utf8'));
        return { ...data, startupMs: readyAt - started };
      } catch (e) { return { ok: false, error: e.code ?? 'run-failed' }; }
    }
    for (let i = 0; i < 3; i++) await run(i);
    for (let r = 0; r < 30; r++) for (let j = 0; j < 3; j++) {
      const i = (j + r) % 3;
      rows[i].analysisMs.push(+(await probe(dirs[i])).ms.toFixed(4));
    }
    for (const order of ['012','120','201','210','102','021']) for (const index of order) {
      rows[index].runs.push(await run(Number(index)));
    }
    for (const row of rows) {
      const good = row.runs.filter(r => r.ok);
      row.summary = { analysisMs: median(row.analysisMs), successfulRuns: good.length,
        ...Object.fromEntries(['startupMs','cpuMs','rssKiB'].map(k => [k, good.length ? median(good.map(r => r[k])) : null])) };
    }
    const result = { ...environment, rows };
    await writeFile('bench/short.json', JSON.stringify(result, null, 2) + '\n');
    console.table(rows.map(({ variant, bytes, tasks, found, summary }) => ({ variant, bytes,
      tasks: tasks.filter(Boolean).length, found: found.filter(Boolean).length, ...summary })));
    if (rows.some(r => r.summary.successfulRuns !== 6)) process.exitCode = 1;
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
