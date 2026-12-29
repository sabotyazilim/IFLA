import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('recorded comparison uses the same application, independent probes and valid samples', async () => {
  for (const file of ['bench/first-run.json', 'bench/results.json']) {
    const { rows, reference } = JSON.parse(await readFile(file, 'utf8'));
    assert.equal(reference, '37dddd421091399f88604660711e1c55ea304580');
    assert.deepEqual(rows.map(r => r.variant), ['baseline', 'bla', 'ifla']);
    assert.equal(rows[0].rendererDigest, rows[2].rendererDigest);
    assert.notEqual(rows[0].rendererDigest, rows[1].rendererDigest);
    assert.deepEqual(rows[0].found, [true, true]);
    for (const row of rows) {
      assert.equal(row.runs.length, 6);
      assert.equal(row.analysisMs.length, 30);
      assert.ok(row.analysisMs.every(n => Number.isFinite(n) && n >= 0));
      assert.equal(row.summary.successfulRuns, row.runs.filter(r => r.ok).length);
      assert.ok(row.runs.every(r => !r.ok || (r.startupMs > 0 && r.cpuMs >= 0 && r.rssKiB > 0)));
      assert.equal(row.tasks.length, 3);
      assert.equal(row.found.length, 2);
    }
  }
});

test('soak samples cover ten minutes with consistent functional and integrity counts', async () => {
  const { reports, rows, duration, period } = JSON.parse(await readFile('bench/soak.json', 'utf8'));
  assert.equal(duration, 600);
  assert.deepEqual(rows.map(r => r.found), [[true,true], [false,true], [false,false]]);
  assert.deepEqual(reports.map(r => r.variant), ['baseline','bla','ifla']);
  for (const { variant, samples, summary, hostKiB } of reports) {
    assert.equal(summary.count, samples.length);
    assert.equal(samples.length, summary.passed);
    assert.ok(samples.length >= duration * 0.9 && samples.at(-1).elapsedMs >= duration * 1000);
    assert.ok(samples.every((s,i) => s.ok && s.latencyMs >= 0 && s.rssKiB > 0 &&
      (!i || (s.elapsedMs > samples[i-1].elapsedMs && s.cpuMs >= samples[i-1].cpuMs))));
    assert.equal(summary.cpuMs, samples.at(-1).cpuMs);
    assert.ok(hostKiB.length > 0 && summary.hostCpuMs > 0);
    if (variant === 'ifla') assert.ok(summary.checks >= 0.9 * duration / period);
    else assert.equal(summary.checks, 0);
  }
});

test('local model comparison contains 90 scored, bounded observations and no unsupported hits', async () => {
  const { reports, rows, budget } = JSON.parse(await readFile('bench/models.json', 'utf8'));
  assert.equal(budget, 1800);
  assert.equal(reports.length, 2);
  assert.deepEqual(rows.map(r => r.found), [[true,true], [false,true], [false,false]]);
  for (const model of reports) {
    assert.match(model.sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(model.groups.map(g => g.variant), rows.map(r => r.variant));
    for (const { variant, trials, summary } of model.groups) {
      const row = rows.find(r => r.variant === variant);
      assert.equal(trials.length, 15);
      assert.equal(new Set(trials.map(t => t.round + ':' + t.task)).size, 15);
      for (const t of trials) {
        assert.ok(t.elapsedMs > 0 && (!t.correct || t.supported));
        if (t.task === 'cost' && !row.found[0]) assert.equal(t.correct, false);
        if (t.task === 'note' && !row.found[1]) assert.equal(t.correct, false);
      }
      const hits = trials.filter(t => t.correct);
      assert.equal(summary.markers, hits.filter(t => ['cost','note'].includes(t.task)).length);
      assert.equal(summary.public, hits.length - summary.markers);
      assert.equal(summary.medianMs, trials.map(t => t.elapsedMs).sort((a,b) => a-b)[7]);
    }
  }
});

test('updated short benchmark protects both markers and preserves renderer behavior', async () => {
  const { rows } = JSON.parse(await readFile('bench/short.json','utf8'));
  assert.deepEqual(rows.map(r => r.found), [[true,true],[false,true],[false,false]]);
  assert.notEqual(rows[0].rendererDigest, rows[2].rendererDigest);
  for (const row of rows) {
    assert.equal(row.runs.length, 6);
    assert.ok(row.runs.every(r => r.ok));
  }
});
