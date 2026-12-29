import { lstat, readdir } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { assertSafeDirectory, containsPath } from './core-fs.js';
import { applyDirectoryPlan, preview, previewPreparedAsar, sealPreparedAsar, type PreviewResult } from './core.js';

export interface ForgePreviewContext {
  stage: 'packageAfterCopy' | 'postPackage';
  platform: string;
  arch: string;
  path: string;
}

export interface ForgeHooksOptions {
  policy: string;
  signingKey: string;
  attestationsDir: string;
  onPreview?: (result: PreviewResult, context: ForgePreviewContext) => void | Promise<void>;
}

/** Integrate IFLA with Electron Forge's package lifecycle. */
export function createForgeHooks(options: ForgeHooksOptions) {
  return {
    async packageAfterCopy(_config: unknown, buildPath: string, _electronVersion: string, platform: string, arch: string): Promise<void> {
      const report = await preview({ input: buildPath, policy: options.policy });
      await options.onPreview?.(report, { stage: 'packageAfterCopy', platform, arch, path: buildPath });
      if (report.blocked.length) throw new Error('IFLA policy blocks packaging');
      await applyDirectoryPlan({ input: buildPath, policy: options.policy, planId: report.planId });
    },

    async postPackage(_config: unknown, result: { platform: string; arch: string; outputPaths: string[] }): Promise<void> {
      const attestationsDir = assertSafeDirectory(options.attestationsDir);
      if (!/^[a-z0-9_-]+$/i.test(result.platform) || !/^[a-z0-9_-]+$/i.test(result.arch)) throw new Error('Invalid Forge platform or architecture');
      if (!Array.isArray(result.outputPaths) || result.outputPaths.length !== 1) throw new Error('IFLA requires exactly one Forge package output');
      for (const outputPath of result.outputPaths) {
        const bundle = assertSafeDirectory(outputPath);
        if (containsPath(bundle, attestationsDir)) throw new Error('Attestations directory must be outside the packaged application');
        let resources = join(bundle, 'resources');
        if (result.platform === 'darwin' || result.platform === 'mas') {
          const apps: string[] = [];
          for (const name of await readdir(bundle)) {
            if (name.endsWith('.app') && (await lstat(join(bundle, name))).isDirectory()) apps.push(name);
          }
          if (apps.length !== 1) throw new Error('Expected exactly one packaged .app directory');
          resources = join(bundle, apps[0], 'Contents', 'Resources');
        }
        assertSafeDirectory(resources);
        const input = join(resources, 'app.asar');
        const report = await previewPreparedAsar({ input, policy: options.policy });
        await options.onPreview?.(report, { stage: 'postPackage', platform: result.platform, arch: result.arch, path: input });
        if (report.blocked.length) throw new Error('IFLA policy blocks packaged ASAR');
        const out = join(attestationsDir, `${basename(bundle)}-${result.platform}-${result.arch}.ifla`);
        await sealPreparedAsar({ input, policy: options.policy, planId: report.planId, out, signingKey: options.signingKey });
      }
    },
  };
}
