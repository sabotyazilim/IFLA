import { createHash, randomUUID } from 'node:crypto';
import { mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { assertSafeDirectory, containsPath, readRegularFile } from './core-fs.js';
import { agentConfig, type AgentOptions } from './mcp.js';

function destination(root: string, client: string) {
  const base = assertSafeDirectory(root);
  switch (client) {
    case 'codex': return join(base, '.codex', 'config.toml');
    case 'vscode': return join(base, '.vscode', 'mcp.json');
    case 'claude': return join(base, '.mcp.json');
    default: throw new Error('Unknown agent');
  }
}

const digest = (text: string) => createHash('sha256').update(text).digest('hex');

export async function manageAgent(project: string, client: string, action: 'install' | 'update' | 'remove',
  config?: AgentOptions, expected?: string) {
  const path = destination(project, client);
  const parent = dirname(path);
  if (config && [config.input, config.input + '.unpacked', config.output, config.previous, config.evidence].some(
    root => root && containsPath(resolve(root), path))) throw new Error('Agent settings must be outside the package');
  if (action === 'install' && client !== 'claude') {
    try { await mkdir(parent); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  assertSafeDirectory(parent);
  function check() {
    const current = readRegularFile(path, 65536).toString('utf8');
    if (!expected || digest(current) !== expected || !current.includes('ifla') ||
        !current.includes('"mcp"')) throw new Error('Agent configuration is unmanaged or changed');
    // Only a standalone IFLA entry can be replaced. Never merge or discard other client settings.
    const args = client === 'codex'
      ? JSON.parse(current.split('\n')[2]?.slice('args = '.length))
      : JSON.parse(current)[client === 'vscode' ? 'servers' : 'mcpServers']?.ifla?.args;
    if (!Array.isArray(args) || args.length < 5 || args.length > 13 || args.length % 2 !== 1 || !args.every(arg => typeof arg === 'string')) {
      throw new Error('Shared configuration');
    }
    const flags = new Map<string, string>();
    for (let i = 5; i < args.length; i += 2) flags.set(args[i], args[i + 1]);
    const original = agentConfig(client, { input: args[2], policy: args[4],
      output: flags.get('--output'), publicKey: flags.get('--public-key'),
      previous: flags.get('--previous'), evidence: flags.get('--evidence') });
    if (current !== original + '\n') throw new Error('Shared or nonstandard configuration');
  }
  if (action === 'remove') {
    check();
    await unlink(path);
    return { path, removed: true };
  }
  if (!config) throw new Error('Agent configuration required');
  const text = agentConfig(client, config) + '\n';
  if (Buffer.byteLength(text) > 65536) throw new Error('Configuration too large');
  if (action === 'install') {
    await writeFile(path, text, { flag: 'wx', mode: 0o600 });
  } else if (action === 'update') {
    check();
    const temp = join(parent, '.ifla-' + randomUUID());
    await writeFile(temp, text, { flag: 'wx', mode: 0o600 });
    try {
      check();
      await rename(temp, path);
    } catch (error) {
      await unlink(temp);
      throw error;
    }
  } else throw new Error('Invalid agent action');
  return { path, sha256: digest(text) };
}
