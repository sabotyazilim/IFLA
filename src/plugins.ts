import { z } from 'zod';
import type { FileEntry } from './core.js';

const id = z.string().regex(/^[a-z][a-z0-9.-]{0,63}$/);
const version = z.string().regex(/^\d{1,6}\.\d{1,6}\.\d{1,6}$/);
const positive = z.number().int().nonnegative().safe();
const spec = z.discriminatedUnion('type', [
  z.strictObject({ id, version, type:z.literal('custom') }),
  z.strictObject({ id, version, type:z.literal('budget'), suffix:z.string().min(1).max(128).optional(),
    maxBytes:positive.optional(), maxFiles:positive.optional() }),
  z.strictObject({ id, version, type:z.literal('require-digest'), path:z.string().min(1).max(1024),
    sha256:z.string().regex(/^[a-f0-9]{64}$/) }),
]);
export type PluginSpec = z.infer<typeof spec>;
export interface SecurityPlugin {
  readonly id: string;
  readonly version: string;
  readonly check: (files: readonly Readonly<FileEntry>[]) => readonly string[];
}

export function definePlugin(plugin: SecurityPlugin): SecurityPlugin {
  if (typeof plugin.check !== 'function') throw new Error('Invalid plugin');
  return Object.freeze({ id:id.parse(plugin.id), version:version.parse(plugin.version), check:plugin.check });
}

export function pluginSpecs(value: unknown): PluginSpec[] {
  const parsed = z.array(spec).max(32).safeParse(value);
  if (!parsed.success || new Set(parsed.data.map(p=>p.id)).size !== parsed.data.length ||
      parsed.data.some(p=>p.type==='budget' && p.maxFiles===undefined && p.maxBytes===undefined)) {
    throw new Error('Invalid or duplicate security plugin');
  }
  return parsed.data;
}

export function evaluatePlugins(specs: PluginSpec[], files: FileEntry[], plugins: readonly SecurityPlugin[] = []) {
  const supplied = new Map(plugins.map(p => [p.id, definePlugin(p)]));
  if (supplied.size !== plugins.length || plugins.some(p=>!specs.some(s=>s.type==='custom' && s.id===p.id))) {
    throw new Error('Unexpected security plugin');
  }
  const inventory = Object.freeze(files.map(({path,size,sha256})=>Object.freeze({path,size,sha256})));
  const paths = new Set(inventory.map(f=>f.path));
  const violations: {path:string; reason:'plugin'; plugin:string}[] = [];
  for (const rule of specs) {
    let failures: readonly string[];
    if (rule.type==='budget') {
      const group = inventory.filter(f=>!rule.suffix || f.path.endsWith(rule.suffix));
      failures = group.length > (rule.maxFiles ?? Infinity) ||
        group.reduce((n,f)=>n+f.size,0) > (rule.maxBytes ?? Infinity) ? ['.'] : [];
    } else if (rule.type==='require-digest') {
      failures = inventory.some(f=>f.path===rule.path && f.sha256===rule.sha256) ? [] : ['.'];
    } else {
      const plugin = supplied.get(rule.id);
      if (!plugin || plugin.version !== rule.version) throw new Error('Missing security plugin or incompatible version: ' + rule.id);
      try {
        failures = plugin.check(inventory);
        if (!Array.isArray(failures) || failures.length > files.length + 1 ||
          failures.some(p=>p!=='.' && !paths.has(p))) throw new Error();
      } catch { throw new Error('Security plugin failed: '+rule.id); }
    }
    for (const path of [...new Set(failures)].sort()) violations.push({path,reason:'plugin',plugin:rule.id});
  }
  return violations;
}
