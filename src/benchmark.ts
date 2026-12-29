import { z } from 'zod';
import { join } from 'node:path';
import { readRegularFile, assertSafeDirectory } from './core-fs.js';

const name = z.enum(['baseline','bla','ifla']);
const n = z.number().nonnegative().finite();
const base = z.object({ reference: z.string().regex(/^[0-9a-f]{40}$/), node: z.string(), electron: z.string(), platform: z.string() });
const release = z.object({ variant:name, rendererDigest:z.string().regex(/^[0-9a-f]{64}$/), found:z.array(z.boolean()).length(2) });
const startup = base.extend({rows:z.array(release.extend({ bytes:n, runs:z.array(z.object({ ok:z.boolean(), startupMs:n.optional() })).min(1) })).length(3)});
const soak = base.extend({rows:z.array(release).length(3), duration:n.positive(), reports:z.array(z.object({
  variant:name, samples:z.array(z.object({ elapsedMs:n, latencyMs:n, ok:z.boolean(), cpuMs:n, rssKiB:n })).min(1),
  summary:z.object({ checks:n.int(), hostCpuMs:n }), hostKiB:z.array(n).min(1)
})).length(3)});
const models = base.extend({rows:z.array(release).length(3), reports:z.array(z.object({
  sha256:z.string().regex(/^[0-9a-f]{64}$/), groups:z.array(z.object({variant:name, trials:z.array(z.object({
    task:z.enum(['entry','page','element','cost','note']), round:n.int(), elapsedMs:n, correct:z.boolean(), supported:z.boolean()
  })).min(1)})).length(3)
})).min(1)});

function percentile(values: number[], p: number) {
  const sorted = [...values].sort((a,b)=>a-b);
  if (!sorted.length) return null;
  if (p === 0.5 && sorted.length % 2 === 0) return (sorted[sorted.length/2-1]+sorted[sorted.length/2])/2;
  return sorted[Math.ceil(p*sorted.length)-1];
}

// Recorded benchmark evidence only. No code or model is ever loaded from the evidence directory.
export function benchmarkReport(directory: string) {
  const root = assertSafeDirectory(directory);
  const read = (file: string) => JSON.parse(readRegularFile(join(root,file),16*1024*1024).toString('utf8'));
  const short = startup.parse(read('short.json'));
  const long = soak.parse(read('soak.json'));
  const llm = models.parse(read('models.json'));
  const environment = JSON.stringify(base.parse(short));
  if ([long,llm].some(r => JSON.stringify(base.parse(r)) !== environment)) throw new Error('Inconsistent benchmark environments');
  const rows = name.options.map(variant => {
    const find = <T extends {variant:string}>(items:T[]) => {
      const match = items.filter(v=>v.variant===variant);
      if (match.length !== 1) throw new Error('Invalid variant set');
      return match[0];
    };
    const a = find(short.rows), b = find(long.reports);
    if ([find(long.rows),find(llm.rows)].some(r=>r.rendererDigest !== a.rendererDigest || r.found.join() !== a.found.join())) {
      throw new Error('Inconsistent renderer or marker evidence');
    }
    const last = b.samples.at(-1)!;
    if (last.elapsedMs < long.duration*1000 || b.samples.some((s,i)=>i>0 &&
      (s.elapsedMs<=b.samples[i-1].elapsedMs || s.cpuMs<b.samples[i-1].cpuMs))) throw new Error('Invalid soak series');
    const valid = a.runs.filter(run=>run.ok && run.startupMs !== undefined);
    const modelResults = llm.reports.map(model => {
      const { trials } = find(model.groups);
      if (new Set(trials.map(t=>t.round+':'+t.task)).size !== trials.length || trials.some(t=>t.correct &&
          (!t.supported || (t.task==='cost' && !a.found[0]) || (t.task==='note' && !a.found[1])))) throw new Error('Invalid model evidence');
      const privateTask = (task:string) => ['cost','note'].includes(task);
      const score = (sensitive:boolean) => {
        const group = trials.filter(t=>privateTask(t.task)===sensitive);
        return { hits:group.filter(t=>t.correct).length, attempts:group.length };
      };
      return { modelSha256:model.sha256, public:score(false), markers:score(true), medianMs:percentile(trials.map(t=>t.elapsedMs),0.5) };
    });
    return { variant, bytes:a.bytes, markers:a.found.filter(Boolean).length, startupMs:percentile(valid.map(r=>r.startupMs!),0.5),
      failedStarts:a.runs.length-valid.length, samples:b.samples.length, failures:b.samples.filter(s=>!s.ok).length,
      p95Ms:percentile(b.samples.map(s=>s.latencyMs),0.95), cpuMs:last.cpuMs, supervisorCpuMs:b.summary.hostCpuMs,
      totalCpuMs:last.cpuMs+b.summary.hostCpuMs, medianKiB:percentile(b.samples.map(s=>s.rssKiB),0.5),
      supervisorKiB:percentile(b.hostKiB,0.5), checks:b.summary.checks, modelResults };
  });
  return { reference:short.reference, durationSeconds:long.duration, rows };
}

export function benchmarkMarkdown(report: ReturnType<typeof benchmarkReport>) {
  return ['# IFLA deney özeti', '', 'BLA ' + report.reference + ' · ' + report.durationSeconds + ' saniye', '',
    '| Sürüm | Paket (B) | Açılış (ms) | Yanıt p95 (ms) | Ana + dış CPU (ms) | Ekran hatası | İşaret | LLM işaret isabeti |',
    '|---|---:|---:|---:|---:|---:|---:|---:|',
    ...report.rows.map(r => ['| '+r.variant,r.bytes,r.startupMs ?? '—',r.p95Ms,r.totalCpuMs,r.failures+'/'+r.samples,r.markers+'/2',
      r.modelResults.reduce((s,m)=>s+m.markers.hits,0)+'/'+r.modelResults.reduce((s,m)=>s+m.markers.attempts,0)+' |'].join(' | ')),
    '', 'CPU toplamı ana ve dış süreci kapsar. Model görevleri sentetik işaretlerle sınırlıdır.'].join('\n');
}
