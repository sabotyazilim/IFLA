import { assertSafeDirectory } from './core-fs.js';
import { loadPublicKey, verifyWithKey } from './core.js';

export interface IntegrityGuardOptions {
  output: string;
  publicKey: string;
  onViolation: (error: Error) => void | Promise<void>;
  intervalMs?: number;
}

/** Verify a signed release before use and monitor it until closed. */
export async function createIntegrityGuard(options: IntegrityGuardOptions) {
  if (typeof options.onViolation !== 'function') throw new Error('onViolation callback is required');
  const interval = options.intervalMs ?? 5000;
  if (!Number.isSafeInteger(interval) || interval < 50 || interval > 3600000) throw new Error('Invalid integrity interval');
  let failure: Error | undefined;
  let closed = false;
  let timer: NodeJS.Timeout | undefined;
  let pending: Promise<void> | undefined;
  const violate = async (cause: unknown): Promise<never> => {
    if (!failure) {
      failure = cause instanceof Error ? cause : new Error(String(cause));
      clearTimeout(timer);
      try { await options.onViolation(failure); } catch { /* state remains failed */ }
    }
    throw failure;
  };
  let root: string;
  let key: ReturnType<typeof loadPublicKey>;
  let manifestSha256: string;
  try {
    root = assertSafeDirectory(options.output);
    // Electron treats paths inside an archive as a virtual filesystem; require a physical release root.
    if (root.split(/[\\/]/).some(part => part.toLowerCase().endsWith('.asar'))) throw new Error('Release root must be outside ASAR');
    key = loadPublicKey(options.publicKey, root);
    manifestSha256 = (await verifyWithKey(root, key)).manifestSha256;
  } catch (error) { return violate(error); }
  const check = async (): Promise<void> => {
    if (failure) throw failure;
    if (closed) throw new Error('Integrity guard is closed');
    if (pending) {
      await pending;
      if (closed) throw new Error('Integrity guard is closed');
      return;
    }
    pending = (async () => {
      try {
        const result = await verifyWithKey(root, key);
        if (result.manifestSha256 !== manifestSha256) throw new Error('Signed release changed during execution');
      } catch (error) { await violate(error); }
    })();
    try { await pending; } finally { pending = undefined; }
    if (failure) throw failure;
    if (closed) throw new Error('Integrity guard is closed');
  };
  const schedule = () => {
    if (!closed && !failure) timer = setTimeout(() => { void check().then(schedule, () => {}); }, interval);
  };
  schedule();
  const close = async () => { closed = true; clearTimeout(timer); if (pending && !failure) await pending.catch(() => {}); };
  async function before<T>(operation: () => T | Promise<T>): Promise<T> {
    await check();
    if (failure || closed) throw failure ?? new Error('Integrity guard is closed');
    return operation();
  }
  return { check, before, close, stop: close, manifestSha256 };
}
