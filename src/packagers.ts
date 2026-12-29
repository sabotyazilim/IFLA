import { join, resolve } from 'node:path';
import { assertSafeDirectory, containsPath } from './core-fs.js';
import { build, preview, previewPreparedAsar, sealPreparedAsar, type PreviewResult } from './core.js';

export interface PackageOptions {
  policy: string;
  signingKey: string;
  out: string;
  onPreview?: (report: PreviewResult) => void | Promise<void>;
}

async function prepare(input: string, options: PackageOptions) {
  const report = await preview({ input, policy: options.policy });
  const planId = report.planId;
  await options.onPreview?.(report);
  return build({ ...options, input, planId });
}

export function iflaRollup(options: PackageOptions) {
  return {
    name: 'ifla',
    async writeBundle(output: { dir?: string }) {
      if (!output.dir) throw new Error('IFLA requires one output directory');
      await prepare(resolve(output.dir), options);
    },
  };
}

export function iflaVite(options: PackageOptions) {
  return { ...iflaRollup(options), apply: 'build' as const, enforce: 'post' as const };
}

interface WebpackCompiler {
  outputPath: string;
  hooks: {
    afterEmit: {
      tapPromise(name: string, callback: (compilation: { errors: unknown[] }) => Promise<void>): void;
    };
  };
}

export function iflaWebpack(options: PackageOptions) {
  return {
    apply(compiler: WebpackCompiler) {
      compiler.hooks.afterEmit.tapPromise('IFLA', async compilation => {
        if (!compilation.errors.length) await prepare(compiler.outputPath, options);
      });
    },
  };
}

interface EsbuildContext {
  initialOptions: { absWorkingDir?: string; outdir?: string; write?: boolean };
  onEnd(callback: (result: { errors: unknown[] }) => Promise<void>): void;
}

export function iflaEsbuild(options: PackageOptions) {
  return {
    name: 'ifla',
    setup(context: EsbuildContext) {
      const { absWorkingDir, outdir, write } = context.initialOptions;
      if (!outdir || write === false) throw new Error('IFLA requires esbuild to write an output directory');
      const input = resolve(absWorkingDir ?? process.cwd(), outdir);
      context.onEnd(async result => {
        if (!result.errors.length) await prepare(input, options);
      });
    },
  };
}

/** Stage a separate app before Builder computes platform signatures. */
export async function prepareElectronBuilder(options: PackageOptions & { input: string; attestation: string }) {
  const input = assertSafeDirectory(options.input);
  const staged = await prepare(input, options);
  const app = join(staged.out, 'app');
  return {
    directories: { app },
    asar: true,
    async afterPack(context: { appOutDir: string; packager: { getResourcesDir(appOutDir: string): string } }) {
      const bundle = assertSafeDirectory(context.appOutDir);
      const resources = assertSafeDirectory(context.packager.getResourcesDir(bundle));
      const out = resolve(options.attestation);
      if (!containsPath(bundle, resources) || [bundle, input, staged.out].some(root => containsPath(root, out))) {
        throw new Error('Unsafe Builder attestation path');
      }
      const archive = join(resources, 'app.asar');
      const { policy, signingKey } = options;
      const report = await previewPreparedAsar({ input: archive, policy });
      const planId = report.planId;
      await options.onPreview?.(report);
      await sealPreparedAsar({ input: archive, policy, signingKey, planId, out });
    },
  };
}
