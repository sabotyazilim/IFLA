import { join, dirname } from 'node:path';
import { copyFile, mkdir, mkdtemp, rename, rm } from 'node:fs/promises';
import { constants } from 'node:fs';
import { assertSafeOutputPath, assertNewOutputPath } from './core-fs.js';
import { reviewPlan, loadPublicKey, verifyWithKey, type PreviewOptions, type FileEntry } from './core.js';
import { scanAsar } from './asar.js';

export interface TrustedOutput { output: string; publicKey: string }
export function groupCounts(values: string[]) {
  const count = new Map<string,number>();
  for (const value of values) count.set(value,(count.get(value) ?? 0) + 1);
  return Object.fromEntries([...count].sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0));
}

export function inventoryDiff(a: FileEntry[], b: FileEntry[], oldDirs: string[] = [], newDirs: string[] = []) {
  const left = new Map(a.map(f => [f.path,f]));
  const right = new Map(b.map(f => [f.path,f]));
  const changes = [];
  for (const path of [...new Set([...left.keys(), ...right.keys()])].sort()) {
    const before = left.get(path), after = right.get(path);
    if (before?.sha256 === after?.sha256 && before?.size === after?.size) continue;
    changes.push({ path, kind: !before ? 'added' : !after ? 'removed' : 'modified',
      oldBytes: before?.size ?? 0, newBytes: after?.size ?? 0 });
  }
  const lhs = new Set(oldDirs), rhs = new Set(newDirs);
  for (const path of lhs) if (!rhs.has(path)) changes.push({path, kind:'removed-directory', oldBytes:0,newBytes:0});
  for (const path of rhs) if (!lhs.has(path)) changes.push({path, kind:'added-directory', oldBytes:0,newBytes:0});
  return changes;
}

export async function reviewRelease(options: PreviewOptions) {
  const { plan,input,planned,before,after,policyDigest } = await reviewPlan(options);
  const summarize = (files: FileEntry[], findings: typeof before) => ({
    files: files.length, bytes: files.reduce((n,f) => n+f.size,0), findings: groupCounts(findings.map(f => f.kind)),
    incomplete: findings.filter(f => ['scan-limit','format-limit','unparsed-javascript','invalid-map'].includes(f.kind)).length,
  });
  return { planId: plan.planId, profile: plan.profile, policyDigest, allowed: plan.blocked.length === 0,
    blocked: plan.blocked, before: summarize(input,before), planned: summarize(planned,after),
    changes: inventoryDiff(input,planned), remaining: after };
}

export async function trustedInventory(options: TrustedOutput) {
  const key = loadPublicKey(options.publicKey, options.output);
  return verifyWithKey(options.output,key);
}

export async function compareSigned(previous: TrustedOutput, current: TrustedOutput) {
  const a = await trustedInventory(previous);
  const b = await trustedInventory(current);
  const changes = inventoryDiff(a.inventory.files,b.inventory.files,a.inventory.directories,b.inventory.directories);
  return { previous: a.manifestSha256, current: b.manifestSha256, changes, counts: groupCounts(changes.map(c => c.kind)),
    deltaBytes: changes.reduce((n,c) => n+c.newBytes-c.oldBytes,0) };
}

export async function verifyPlan(options: PreviewOptions & TrustedOutput) {
  const { plan, planned, directories, archive } = await reviewPlan(options);
  const verified = await trustedInventory(options);
  let observed = verified.inventory;
  if (archive) {
    const asar = await scanAsar(join(options.output,'app','app.asar'));
    const archiveFile = observed.files.find(f => f.path === 'app.asar');
    if (archiveFile?.sha256 !== asar.archiveSha256) throw new Error('Archive changed');
    const physical = [{ path:'app.asar', size:asar.archiveSize,sha256:asar.archiveSha256 },
      ...asar.files.filter(f=>f.unpacked).map(f=>({...f,path:'app.asar.unpacked/'+f.path}))];
    const dirs = asar.sidecarExists ? ['app.asar.unpacked',...asar.unpackedDirectories.map(d=>'app.asar.unpacked/'+d)] : [];
    if (inventoryDiff(physical,observed.files,dirs,observed.directories).length) throw new Error('Unexpected signed ASAR contents');
    observed = asar;
  }
  const changes = inventoryDiff(planned,observed.files,directories,observed.directories);
  if (archive) {
    for (const [i,file] of planned.entries()) {
      const actual = observed.files[i];
      if (actual?.path !== file.path || !('unpacked' in file) || !('executable' in file)) continue;
      if (!('unpacked' in actual) || !('executable' in actual) || file.unpacked !== actual.unpacked || file.executable !== actual.executable) {
        changes.push({path:file.path,kind:'archive-flags',oldBytes:file.size,newBytes:actual.size});
      }
    }
  }
  return { planId:plan.planId, manifest:verified.manifestSha256, matches: !changes.length && !plan.blocked.length,
    blocked:plan.blocked.length, changes };
}

// Restore into a new directory only. Never edit a damaged installation or the trusted backup.
export async function restoreSigned(options: TrustedOutput & { out: string }) {
  const target = assertSafeOutputPath(options.output,options.out);
  const key = loadPublicKey(options.publicKey,options.output);
  const original = await verifyWithKey(options.output,key);
  const stage = await mkdtemp(join(dirname(target),'.ifla-recovery-'));
  try {
    await mkdir(join(stage,'app'));
    for (const dir of original.inventory.directories) await mkdir(join(stage,'app',dir),{recursive:true});
    for (const path of ['manifest.json','manifest.sig', ...original.inventory.files.map(f=>join('app',f.path))]) {
      await copyFile(join(options.output,path),join(stage,path),constants.COPYFILE_EXCL);
    }
    const restored = await verifyWithKey(stage,key);
    if (restored.manifestSha256 !== original.manifestSha256) throw new Error('Backup changed');
    assertNewOutputPath(target);
    await rename(stage,target);
    return { output:target, manifestSha256:restored.manifestSha256, files:restored.files };
  } finally { await rm(stage,{recursive:true,force:true}); }
}
