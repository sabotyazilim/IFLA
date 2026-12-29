import { createHash } from 'node:crypto';
import { mkdir, readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const revision = '37dddd421091399f88604660711e1c55ea304580';
const archive = 'node_modules/.cache/ifla-bla.tar.gz';
const folder = 'node_modules/.cache/ifla-reference';
const digest = createHash('sha256').update(await readFile(archive)).digest('hex');
if (digest !== '3b70636a046b17c5af5fba8ab2e3ce2895e2d9cfa86be195dfd76b0b42b21a3d') throw new Error('Unexpected BLA archive');
await mkdir(folder, { recursive: true });
const opts = { stdio: 'inherit', windowsHide: true };
execFileSync('tar', ['-xf', archive, '-C', folder, '--strip-components', '1',
  ...['src','package-lock.json','package.json','tsconfig.json','LICENSE'].map(n => 'bla-' + revision + '/' + n)], opts);
if (!process.env.npm_execpath) throw new Error('Use npm run bench:prepare');
execFileSync(process.execPath, [process.env.npm_execpath, 'ci', '--prefix', folder, '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], opts);
execFileSync(process.execPath, [join('node_modules','typescript','bin','tsc'), '-p', folder,
  '--declaration', 'false', '--declarationMap', 'false', '--sourceMap', 'false'], opts);
