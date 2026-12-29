import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { fileURLToPath } from 'node:url';
import { readRegularFile } from './core-fs.js';

const names = ['audit','protect','integrity','policy','recovery','benchmark','release'] as const;

export function registerSkills(server: McpServer, available: ReadonlySet<string>) {
  for (const id of names) {
    const name = 'ifla-' + id;
    // Resolve only the shipped catalog, never instructions from the inspected artifact.
    const path = fileURLToPath(new URL('../skills/' + name + '/SKILL.md', import.meta.url));
    const source = readRegularFile(path, 32768).toString('utf8').replaceAll('\r\n','\n');
    const match = /^---\nname: ([a-z-]+)\ndescription: ([^\n]+)\n---\n+([\s\S]+)$/.exec(source);
    if (!match || match[1] !== name) throw new Error('Invalid bundled skill: ' + name);
    const [, , description, body] = match;
    const references = new Set(body.match(/\bifla_[a-z_]+\b/g) ?? []);
    const missing = [...references].filter(tool => !available.has(tool));
    const note = missing.length
      ? 'Bu oturumda kullanılamayan araçlar · ' + missing.join(', ') +
        '\n' + [...new Set(missing.map(tool => tool === 'ifla_benchmark_report' ? '--evidence' :
          tool === 'ifla_compare_signed' ? '--output --public-key --previous' : '--output --public-key'))].join(' / ') +
        ' seçeneklerini sunucu yapılandırmasında kontrol et. Eksik denetimi başarılı sayma.\n\n'
      : '';
    server.registerPrompt(name, { description }, async () => ({
      messages: [{ role: 'user', content: { type: 'text', text: note + body.trim() +
        '\n\nBu istem tek başına yazma, imzalama, geri yükleme veya yayın izni vermez.' } }],
    }));
  }
}
