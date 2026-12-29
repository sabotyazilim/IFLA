import { lstat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { scanAsar } from './asar.js';
import { assertSafeDirectory, readRegularFile } from './core-fs.js';
import { createHash } from 'node:crypto';
import { scanFiles, type FileEntry } from './core.js';

import { reviewComments, mapContainsSensitiveSource, sensitiveInlineScript } from './comments.js';
import { checkFormat, type FormatIssue } from './structure.js';

export interface ExposureFinding {
  path: string;
  kind: 'sensitive-comment' | 'unparsed-javascript' | 'sensitive-map' | 'source-map' | 'embedded-source' | 'mapping-url' | 'debug-symbols' | 'private-key' | 'environment' | 'invalid-map' | 'scan-limit' | 'plaintext-secret' | FormatIssue;
}

const limit = 8 * 1024 * 1024;

function embedded(map: unknown): boolean {
  if (!map || typeof map !== 'object') return false;
  const { sourcesContent, sections } = map as Record<string, unknown>;
  if (Array.isArray(sourcesContent) && sourcesContent.some(value => typeof value === 'string' && value.length > 0)) return true;
  return Array.isArray(sections) && sections.some(section => embedded(section?.map));
}

/** Inventory and report exposures without printing source text or credential values. */
export async function inspectRelease(input: string) {
  const directory = (await lstat(input)).isDirectory();
  if (!directory && !/\.asar$/i.test(input)) {
    const { hashRegularFile } = await import('./core-fs.js');
    const files = [{ path: basename(input), ...await hashRegularFile(input) }];
    return { files, findings: await inspectFiles(dirname(input), files) };
  }
  const archive = directory ? undefined : await scanAsar(input);
  const files = archive?.files ?? (await scanFiles(assertSafeDirectory(input))).files;
  const findings = await inspectFiles(input, files, archive);
  return { files, findings };
}

export async function inspectFiles(input: string, files: FileEntry[], archive?: Awaited<ReturnType<typeof scanAsar>>, terms: string[] = [], edits?: ReadonlyMap<string, Buffer>) {
  const findings: ExposureFinding[] = [];
  for (const { path, size, sha256 } of files) {
    const report = (kind: ExposureFinding['kind']) => findings.push({ path, kind });
    if (/(^|\/)\.env(?:\.|$)/i.test(path)) report('environment');
    if (/\.(?:pdb|debug|dwarf)$/i.test(path)) report('debug-symbols');
    const map = /\.map$/i.test(path);
    if (map) report('source-map');
    const textCandidate = map || /(?:^|\/)\.env(?:\.|$)/i.test(path) || /\.(?:[cm]?[jt]sx?|html?|css|pem|key|json|txt|ya?ml|toml|ini|py|properties|xml|conf)$/i.test(path);
    if (size > limit) {
      report(textCandidate ? 'scan-limit' : 'format-limit');
      continue;
    }
    const bytes = edits?.get(path) ?? (archive ? await archive.readEntry(path, limit) : readRegularFile(join(input, path), limit));
    if (createHash('sha256').update(bytes).digest('hex') !== sha256) throw new Error('Input changed during inspection');
    for (const issue of checkFormat(path, bytes)) report(issue);
    if (!textCandidate) continue;
    if (/\.[cm]?js$/i.test(path)) {
      try { if (reviewComments(bytes, terms)) report('sensitive-comment'); }
      catch { report('unparsed-javascript'); }
    }
    if (/\.html?$/i.test(path)) {
      try { if (sensitiveInlineScript(bytes, terms)) report('sensitive-comment'); }
      catch { report('unparsed-javascript'); }
    }
    const text = bytes.toString('utf8');
    if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(text)) report('private-key');
    // Match literal assignments only. Never retain matched values in reports.
    if (/\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password|auth[_-]?token|ifla_master_key)\b["']?\s*[:=]\s*(?:["'][^"'$\r\n]{8,}["']|[A-Za-z0-9_+/-]{16,}(?=[=\s,;#]|$))/i.test(text) ||
        /\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{60,})\b/.test(text)) report('plaintext-secret');
    if (map) {
      try {
        const parsed = JSON.parse(text);
        if (parsed?.version !== 3) report('invalid-map');
        if (mapContainsSensitiveSource(parsed, terms)) report('sensitive-map');
        if (embedded(parsed)) report('embedded-source');
      } catch { report('invalid-map'); }
    } else {
      const reference = /[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g;
      let mapped = false;
      for (const match of text.matchAll(reference)) {
        if (!mapped) report('mapping-url');
        mapped = true;
        const uri = match[1];
        if (!/^data:/i.test(uri)) continue;
        try {
          const comma = uri.indexOf(',');
          const payload = decodeURIComponent(uri.slice(comma + 1));
          const json = uri.slice(0, comma).toLowerCase().endsWith(';base64') ? Buffer.from(payload, 'base64').toString('utf8') : payload;
          const parsed = JSON.parse(json);
          if (mapContainsSensitiveSource(parsed, terms)) report('sensitive-map');
          if (embedded(parsed)) report('embedded-source');
        } catch { report('invalid-map'); }
      }
    }
  }
  return findings;
}
