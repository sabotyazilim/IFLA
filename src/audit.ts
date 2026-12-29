import { createHash } from 'node:crypto';
import { basename, dirname, join } from 'node:path';
import { lstat } from 'node:fs/promises';
import { scanAsar } from './asar.js';
import { assertSafeDirectory, readRegularFile, hashRegularFile } from './core-fs.js';
import { scanFiles, parsePolicy, preview, type PreviewOptions } from './core.js';
import { groupCounts } from './reports.js';

export async function profileMatrix(input: string, policy: string) {
  const bytes = readRegularFile(policy,1024*1024);
  const active = parsePolicy(bytes);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const names = active.profile ? Object.keys(JSON.parse(bytes.toString('utf8')).profiles).sort() : [undefined];
  if (names.length > 16) throw new Error('Too many profiles for a single comparison');
  const rows = [];
  for (const profile of names) {
    try {
      const report = await preview({input,policy,profile,expectedPolicyHash:digest});
      rows.push({ profile, active:active.profile === profile, allowed:!report.blocked.length, keep:report.keep.length,
        remove:report.remove.length, edits:new Set([...report.redacted,...report.metadataCleaned,...report.projected]).size,
        reasons:groupCounts(report.blocked.map(b=>b.reason)) });
    } catch { rows.push({profile,allowed:false,error:'Profile could not be applied'}); }
  }
  return rows;
}

export function policySummary(options: Pick<PreviewOptions,'policy'|'profile'>) {
  const bytes = readRegularFile(options.policy,1024*1024);
  const p = parsePolicy(bytes,options.profile);
  return { digest:createHash('sha256').update(bytes).digest('hex'), profile:p.profile, required:p.required.length,
    exclusions:p.remove.length, pathRules:p.denyPaths.length+p.denyGlobs.length, hashRules:p.denySha256.length,
    denyFormats:p.denyFormats, serverOnlyRules:p.serverOnly.length, commentRules:p.terms.length, redact:!!p.redact,
    metadataTargets:p.strip.length, maxFileBytes:p.maxFileBytes, blockFindings:p.blockFindings };
}

export async function componentAudit(input: string, kind: 'wasm'|'package'|'html') {
  const directory = (await lstat(input)).isDirectory();
  const archive = !directory && /\.asar$/i.test(input) ? await scanAsar(input) : undefined;
  const files = directory ? (await scanFiles(assertSafeDirectory(input))).files :
    archive?.files ?? [{path:basename(input),...await hashRegularFile(input)}];
  const root = directory ? input : dirname(input);
  const results = [];
  const pattern = { wasm:/\.wasm$/i, package:/(^|\/)package\.json$/, html:/\.html?$/i }[kind];
  let remaining = 32*1024*1024;
  for (const {path,size,sha256} of files) {
    if (!pattern.test(path)) continue;
    if (size > Math.min(remaining,8388608)) { results.push({path,status:'limit'}); continue; }
    remaining -= size;
    const b = archive ? await archive.readEntry(path,8388608) : readRegularFile(join(root,path),8388608);
    if (createHash('sha256').update(b).digest('hex') !== sha256) throw new Error('Artifact changed');
    try {
      if (kind === 'wasm') {
        // Inspect descriptors only. Never instantiate a module or call its start function.
        const module = await WebAssembly.compile(new Uint8Array(b));
        results.push({ path, status:'valid', imports:groupCounts(WebAssembly.Module.imports(module).map(i=>i.kind)),
          exports:groupCounts(WebAssembly.Module.exports(module).map(i=>i.kind)) });
      } else if (kind === 'package') {
        const p = JSON.parse(b.toString('utf8'));
        if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error();
        results.push({path,sha256, private:p.private===true, declaresVersion:typeof p.version === 'string',
          directDependencies:Object.keys(p.dependencies ?? {}).length, developmentDependencies:Object.keys(p.devDependencies ?? {}).length,
          installHooks:['preinstall','install','postinstall'].filter(k=>typeof p.scripts?.[k]==='string')});
      } else {
        const {parse} = await import('parse5');
        const stack: import('parse5').DefaultTreeAdapterTypes.Node[] = [parse(b.toString('utf8'))];
        let metaPolicy=false, inlineScripts=0, handlers=0, remoteScripts=0;
        while (stack.length) {
          const node = stack.pop()!;
          if ('childNodes' in node) for (const c of node.childNodes) stack.push(c);
          if (!('tagName' in node)) continue;
          const attrs = Object.fromEntries(node.attrs.map(a=>[a.name,a.value]));
          handlers += node.attrs.filter(a=>/^on[a-z]+$/.test(a.name)).length;
          if (node.tagName==='meta' && attrs['http-equiv']?.toLowerCase()==='content-security-policy' && attrs.content) metaPolicy=true;
          if (node.tagName==='script') {
            if (!attrs.src) inlineScripts++;
            else if (/^(?:https?:)?\/\//i.test(attrs.src.trim())) remoteScripts++;
          }
        }
        results.push({path,metaPolicy,inlineScripts,handlers,remoteScripts});
      }
    } catch { results.push({path,status:'unreadable'}); }
  }
  return results;
}
