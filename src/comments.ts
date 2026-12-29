import { parse as parseHtml, type DefaultTreeAdapterTypes as Html } from 'parse5';
import { parse, type Comment } from 'acorn';

const sensitive = /(?:^|[^a-z0-9])(?:internal|private|confidential|secret|password|passwd|api[_ -]?key|access[_ -]?token|authorization|credential|client[_ -]?secret|gizli|dahili|şifre|parola)(?![a-z0-9])|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|sk-|AKIA)[A-Za-z0-9_-]{12,}/iu;

function flagged(text: string, terms: string[]) {
  const normalized = text.normalize('NFKC').toLowerCase();
  return sensitive.test(normalized) || terms.some(term => normalized.includes(term));
}

export function comments(text: string) {
  for (const sourceType of ['module', 'script'] as const) {
    const found: Comment[] = [];
    try {
      parse(text, { ecmaVersion: 'latest', sourceType, allowReturnOutsideFunction: sourceType === 'script',
        allowHashBang: true, onComment: found });
      return found;
    } catch { /* Retry CommonJS scripts. Never include source fragments in errors. */ }
  }
  throw new Error('JavaScript parsing failed');
}

export function reviewComments(bytes: Buffer, terms: string[] = []) {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  const found = comments(text).filter(c => flagged(c.value, terms));
  if (!found.length) return;
  if (found.some(c => /@(?:license|preserve)|copyright|SPDX-License-Identifier/i.test(c.value) ||
      text.startsWith('/*!', c.start) || text.startsWith('#!', c.start))) return { protected: true as const };
  let pos = 0;
  const parts: string[] = [];
  for (const c of found) {
    parts.push(text.slice(pos, c.start), text.slice(c.start, c.end).replace(/[^\r\n\u2028\u2029]/g, ' '));
    pos = c.end;
  }
  const clean = parts.join('') + text.slice(pos);
  comments(clean);
  return { protected: false as const, bytes: Buffer.from(clean) };
}

export function mapContainsSensitiveSource(map: unknown, terms: string[] = []): boolean {
  if (typeof map !== 'object' || !map) return false;
  const { sourcesContent, sections } = map as Record<string, unknown>;
  return (Array.isArray(sourcesContent) && sourcesContent.some(value => typeof value === 'string' && flagged(value, terms))) ||
    (Array.isArray(sections) && sections.some(section => mapContainsSensitiveSource(section?.map, terms)));
}

// Inline scripts may be bound to CSP hashes. Report them without changing the document.
export function sensitiveInlineScript(bytes: Buffer, terms: string[]) {
  const doc = parseHtml(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const pending: Html.Node[] = [doc];
  while (pending.length) {
    const node = pending.pop()!;
    if ('childNodes' in node) for (const child of node.childNodes) pending.push(child);
    if ('content' in node) pending.push(node.content);
    if (!('tagName' in node)) continue;
    for (const { name, value } of node.attrs) {
      if (/^on[a-z]+$/i.test(name) && flagged(value, terms) && reviewComments(Buffer.from(value), terms)) return true;
    }
    if (node.tagName !== 'script') continue;
    const type = node.attrs.find(a => a.name === 'type')?.value.trim().toLowerCase();
    if (type && type !== 'module' && !/(java|ecma)script/.test(type)) continue;
    for (const part of node.childNodes) {
      if ('value' in part && reviewComments(Buffer.from(part.value), terms)) return true;
    }
  }
  return false;
}
