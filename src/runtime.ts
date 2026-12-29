import { spawn } from 'node:child_process';
import { realpathSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { assertSafeDirectory, containsPath } from './core-fs.js';
import { loadPublicKey, verifyWithKey } from './core.js';

export interface RuntimeOptions {
  output: string;
  publicKey: string;
  electron: string;
  intervalMs?: number;
  signal?: AbortSignal;
  onReady?: (pid: number) => void;
  stdio?: 'inherit' | 'ignore';
}

/** Supervise one Electron main process from a trusted Node host. */
export async function runVerified(options: RuntimeOptions) {
  const root = assertSafeDirectory(options.output);
  const key = loadPublicKey(options.publicKey, root);
  const executable = realpathSync.native(resolve(options.electron));
  if (!statSync(executable).isFile()) throw new Error('Invalid Electron executable');
  const interval = options.intervalMs ?? 5000;
  if (!Number.isSafeInteger(interval) || interval < 50 || interval > 3600000) throw new Error('Invalid integrity interval');
  if (containsPath(root, executable)) throw new Error('Use an external trusted Electron executable');
  let checks = 0;
  const first = await verifyWithKey(root, key);
  checks++;
  const check = async () => {
    const current = await verifyWithKey(root, key);
    if (first.manifestSha256 !== current.manifestSha256) throw new Error('Signed release changed during execution');
    checks++;
  };
  const archive = first.inventory.files.some(f => f.path === 'app.asar') &&
    !first.inventory.files.some(f => f.path === 'package.json');
  const target = archive ? join(root, 'app', 'app.asar') : join(root, 'app');
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) =>
    !/^(IFLA_|ELECTRON_RUN_AS_NODE$|NODE_OPTIONS$|NODE_PATH$)/i.test(name)));
  options.signal?.throwIfAborted();
  const child = spawn(executable, [target], { env, stdio: options.stdio ?? 'inherit', windowsHide: true });
  let timer: NodeJS.Timeout | undefined;
  let pending: Promise<void> | undefined;
  let failure: Error | undefined;
  let closed = false;
  const stop = (error: Error) => {
    failure ??= error;
    if (!closed && child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  };
  const abort = () => stop(new Error('Runtime cancelled'));
  const schedule = () => {
    if (closed || failure) return;
    timer = setTimeout(() => {
      pending = check().then(schedule, stop);
    }, interval);
  };
  const exit = new Promise<number | null>((resolveExit, reject) => {
    child.once('error', reject);
    child.once('exit', code => { closed = true; resolveExit(code); });
    child.once('spawn', () => {
      schedule();
      try { options.onReady?.(child.pid!); } catch { stop(new Error('Runtime callback failed')); }
    });
  });
  options.signal?.addEventListener('abort', abort, { once: true });
  try {
    const code = await exit;
    await pending;
    if (failure) throw failure;
    await check();
    if (code !== 0) throw new Error('Electron process failed');
    return { checks, manifestSha256: first.manifestSha256 };
  } finally {
    closed = true;
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', abort);
  }
}
