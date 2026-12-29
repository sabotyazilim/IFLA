import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import electron from 'electron';
import { runVerified } from 'ifla';
import { fileURLToPath } from 'node:url';

const exec = promisify(execFile);
const duration = 600;
const period = 5;
const quantile = (values, p) => [...values].sort((a,b) => a-b)[Math.ceil(values.length * p)-1];

export const setup = 'app.setPath("userData", process.env.BENCH_PROFILE);\n';
export const workload = [
  'const start = performance.now();',
  'const samples = [];',
  'while (performance.now() - start < ' + duration * 1000 + ') {',
  '  await new Promise(r => setTimeout(r, 1000));',
  '  const now = performance.now();',
  "  const text = await window.webContents.executeJavaScript('document.querySelector(\"#result\").textContent');",
  '  const latency = performance.now() - now;',
  '  const cpu = process.cpuUsage();',
  '  samples.push({ elapsedMs: Math.round(now-start), latencyMs: +latency.toFixed(3), ok: text === result,',
  '    cpuMs: (cpu.user+cpu.system)/1000, rssKiB: app.getAppMetrics().reduce((s,p) => s+p.memory.workingSetSize,0) });',
  '  if (samples.length % 30 === 0) require("node:fs").writeFileSync(process.env.BENCH_SAMPLE,JSON.stringify(samples));',
  '}',
  'require("node:fs").writeFileSync(process.env.BENCH_SAMPLE,JSON.stringify(samples));',
].join('\n');

async function supervisor() {
  const { BENCH_VARIANT: variant, BENCH_DIR: dir, BENCH_ROOT: root, BENCH_SAMPLE: sample } = process.env;
  const timeout = (duration + 60) * 1000;
  const cpu = process.cpuUsage();
  const hostKiB = [];
  const timer = setInterval(() => hostKiB.push(process.memoryUsage().rss/1024),1000);
  let checks = 0;
  try {
    if (variant === 'ifla') {
      ({ checks } = await runVerified({ output: join(root,'signed'), publicKey: join(root,'public.pem'),
        electron, stdio: 'ignore', intervalMs: period * 1000, signal: AbortSignal.timeout(timeout) }));
    } else {
      await exec(electron,[dir], { timeout, windowsHide: true });
    }
  } finally { clearInterval(timer); }
  const used = process.cpuUsage(cpu);
  const samples = JSON.parse(await readFile(sample,'utf8'));
  const latency = samples.map(s => s.latencyMs);
  const rss = samples.map(s => s.rssKiB);
  const last = samples.at(-1);
  const summary = {
    durationMs: last.elapsedMs, count: samples.length, passed: samples.filter(s => s.ok).length,
    medianMs: quantile(latency,0.5), p95Ms: quantile(latency,0.95), peakMs: Math.max(...latency),
    cpuMs: last.cpuMs, medianKiB: quantile(rss,0.5), peakKiB: Math.max(...rss),
    hostCpuMs: (used.user + used.system)/1000, hostMedianKiB: quantile(hostKiB,0.5), checks,
  };
  if (summary.durationMs < duration * 1000 || summary.passed !== summary.count || summary.count < duration * 0.9 ||
      (variant === 'ifla' && checks < duration / period * 0.9)) throw new Error('Long run failed');
  await writeFile(join(root,variant+'.json'),JSON.stringify({ variant, summary, samples, hostKiB }));
}

export async function soak(root, dirs, rows, env) {
  const jobs = await Promise.allSettled(rows.map(async ({ variant }, i) => {
    const config = { ...env, BENCH_VARIANT: variant, BENCH_DIR: dirs[i], BENCH_ROOT: root,
      BENCH_SAMPLE: join(root, variant+'.samples'), BENCH_PROFILE: join(root,'profile-'+variant) };
    await exec(process.execPath,[fileURLToPath(import.meta.url),'--supervise'],{ env: config, windowsHide: true, timeout: (duration+90)*1000 });
    return JSON.parse(await readFile(join(root,variant+'.json'),'utf8'));
  }));
  for (const job of jobs) if (job.status === 'rejected') throw job.reason;
  const reports = jobs.map(j => j.value);
  console.table(reports.map(r => ({ variant: r.variant,...r.summary })));
  return { duration, period, reports };
}

if (process.argv[2] === '--supervise') await supervisor();
