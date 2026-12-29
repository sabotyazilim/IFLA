#!/usr/bin/env node
import { build, preview, verify } from './core.js';
import { inspectRelease } from './inspect.js';

const usage = `Usage:
  ifla mcp <input> --policy <file> [--output <package> --public-key <pem>] [--previous <package>] [--evidence <directory>]
  ifla agent-install|agent-update <project> --client <name> --input <package> --policy <file> [--output <package> --public-key <pem>] [--previous <package>] [--evidence <directory>] [--sha256 <previous>]
  ifla agent-remove <project> --client <name> --sha256 <previous>
  ifla agent-config <input> --client codex|vscode|claude --policy <file> [--output <package> --public-key <pem>] [--previous <package>] [--evidence <directory>]
  ifla auto-preview <root> --policy <file> [--profile <name>]
  ifla discover <root> [--offset <n>] [--limit <n>]
  ifla init <policy>
  ifla doctor <policy>
  ifla mtd-init <vault> --policy <file> --profiles <a,b> --interval <seconds> --event-key <pem>
  ifla mtd-watch <vault>
  ifla policy-sign <policy> --instance <id> --generation <number> --event-key <private-pem>
  ifla mtd-policy <vault> --policy <file> --event <json>
  ifla mtd-status <vault>
  ifla mtd-tick <vault> [--event <json>]
  ifla vault-preview <input> --vault <vault> --policy <file> [--profile <name>]
  ifla os-init|os-bind <vault>
  ifla key-init|key-list|key-rotate|key-rewrap <vault>
  ifla key-revoke <vault> --id <key-id>
  ifla vault-build <input> --vault <vault> --policy <file> --plan-id <id> --out <directory> [--profile <name>]
  ifla vault-verify <output> --vault <vault> --id <key-id>
  ifla formats <input>
  ifla inspect <input>
  ifla preview <input> --policy <file> [--profile <name>]
  ifla lint <input> --policy <file> [--profile <name>] [--sarif]
  ifla build <input> --policy <file> --plan-id <id> --out <directory> --signing-key <pem> [--profile <name>]
  ifla run <output> --public-key <pem> --electron <executable> [--interval-ms <ms>]
  ifla review <input> --policy <file> [--profile <name>]
  ifla verify-plan <input> --policy <file> --output <package> --public-key <pem> [--profile <name>]
  ifla compare <output> --previous <package> --public-key <pem> [--previous-key <pem>]
  ifla restore <backup> --out <directory> --public-key <pem>
  ifla bench-report <evidence-directory> [--markdown]
  ifla integrity <output> --public-key <pem>
  ifla verify <output> --public-key <pem> [--asar <app.asar>]
  ifla serve <repository> --port <port>
  ifla repository <output> --out <directory> --version <integer> --expires <ISO-date> --public-key <pem> --update-key <pem> (--root-key <pem> | --trusted-root <file>)
  ifla update <store> --url <base> --trusted-root <file> --public-key <pem> --health <executable>
  ifla current <store> --public-key <pem>
  ifla history <store>
  ifla rollback <store> --public-key <pem> [--version <integer>]`;

function options(args: string[], expected: string[], optional: string[] = []): Record<string, string> {
  const result: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i];
    const value = args[i + 1];
    if (!name?.startsWith('--') || ![...expected, ...optional].includes(name) || !value || value.startsWith('--') || result[name]) {
      throw new Error(`Invalid option ${name ?? ''}\n${usage}`);
    }
    result[name] = value;
  }
  for (const name of expected) {
    if (!result[name]) throw new Error(`Missing ${name}\n${usage}`);
  }
  return result;
}

function vault(directory: string, variable = 'IFLA_MASTER_KEY') {
  return { directory, masterKey: async () => {
    if (variable === 'IFLA_MASTER_KEY' && process.env.IFLA_KEY_PROVIDER === 'dpapi') {
      const { windowsVault } = await import('./os-key.js');
      return windowsVault(directory).masterKey();
    }
    if (process.env.IFLA_KEY_PROVIDER && process.env.IFLA_KEY_PROVIDER !== 'env') throw new Error('Unknown key provider');
    const encoded = process.env[variable];
    if (!encoded || !/^[A-Za-z0-9+/]{43}=$/.test(encoded)) throw new Error('Expected ' + variable + ' in base64');
    return Buffer.from(encoded, 'base64');
  } };
}

async function main(): Promise<void> {
  const [command, target, ...rest] = process.argv.slice(2);
  if (!command || !target || target.startsWith('--')) throw new Error(usage);
  if (command === 'agent-install' || command === 'agent-update' || command === 'agent-remove') {
    const { manageAgent } = await import('./agents.js');
    const action = command === 'agent-install' ? 'install' : command === 'agent-remove' ? 'remove' : 'update';
    const required = action === 'remove' ? ['--client'] : ['--client', '--input', '--policy'];
    if (action !== 'install') required.push('--sha256');
    const args = options(rest, required, action === 'remove' ? [] : ['--output', '--public-key', '--previous', '--evidence']);
    const config = action === 'remove' ? undefined : {
      input: args['--input'], policy: args['--policy'], output: args['--output'], publicKey: args['--public-key'],
      previous: args['--previous'], evidence: args['--evidence'],
    };
    console.log(JSON.stringify(await manageAgent(target, args['--client'], action, config, args['--sha256'])));
  } else if (command === 'mcp' || command === 'agent-config') {
    const args = options(rest, command === 'mcp' ? ['--policy'] : ['--policy', '--client'], ['--output','--public-key','--previous','--evidence']);
    const { agentConfig, serve } = await import('./mcp.js');
    const config = { input: target, policy: args['--policy'], output: args['--output'], publicKey: args['--public-key'],
      previous:args['--previous'], evidence:args['--evidence'] };
    if (command === 'mcp') await serve(config);
    else console.log(agentConfig(args['--client'], config));
  } else if (command === 'auto-preview') {
    const args = options(rest,['--policy'],['--profile']);
    const { autoPreview } = await import('./project.js');
    const result = await autoPreview(target,args['--policy'],args['--profile']);
    console.log(JSON.stringify(result,null,2));
    if (result.blocked.length) process.exitCode = 2;
  } else if (command === 'discover') {
    const args = options(rest, [], ['--offset', '--limit']);
    const { discover } = await import('./project.js');
    console.log(JSON.stringify(await discover(target, Number(args['--offset'] ?? 0), Number(args['--limit'] ?? 50))));
  } else if (command === 'init' || command === 'doctor') {
    options(rest, []);
    const { initPolicy, doctor } = await import('./project.js');
    if (command === 'init') console.log(JSON.stringify(await initPolicy(target)));
    else {
      const report = doctor(target);
      console.log(JSON.stringify(report));
      if (!report.supported) process.exitCode = 2;
    }
  } else if (command === 'os-init' || command === 'os-bind') {
    options(rest,[]);
    const { initializeWindowsVault,bindWindowsVault } = await import('./os-key.js');
    console.log(JSON.stringify(command==='os-init' ? await initializeWindowsVault(target) : await bindWindowsVault(vault(target))));
  } else if (command.startsWith('key-')) {
    const { initializeVault, rekeyVault, rotateKey, revokeKey, listKeys } = await import('./security.js');
    const store = vault(target);
    const args = options(rest, command === 'key-revoke' ? ['--id'] : []);
    switch (command) {
      case 'key-init': console.log(JSON.stringify(await initializeVault(store))); break;
      case 'key-rewrap': console.log(JSON.stringify(await rekeyVault(store, vault(target, 'IFLA_NEXT_MASTER_KEY').masterKey))); break;
      case 'key-list': console.log(JSON.stringify(await listKeys(store))); break;
      case 'key-rotate': console.log(JSON.stringify(await rotateKey(store))); break;
      case 'key-revoke': console.log(JSON.stringify(await revokeKey(store, args['--id']))); break;
      default: throw new Error(usage);
    }
  } else if (command === 'mtd-watch') {
    options(rest,[]);
    const { watchRotation } = await import('./security.js');
    const controller = new AbortController();
    const stop = () => controller.abort();
    process.once('SIGINT',stop);
    process.once('SIGTERM',stop);
    try {
      await watchRotation(vault(target),{ signal:controller.signal, onChange:report=>console.log(JSON.stringify(report)) });
    } finally {
      process.off('SIGINT',stop);
      process.off('SIGTERM',stop);
    }
  } else if (command === 'policy-sign') {
    const args = options(rest,['--instance','--generation','--event-key']);
    const { signPolicyChange } = await import('./security.js');
    console.log(JSON.stringify(signPolicyChange(target,args['--instance'],Number(args['--generation']),args['--event-key'])));
  } else if (command === 'mtd-policy') {
    const args = options(rest,['--policy','--event']);
    const { applyPolicyChange } = await import('./security.js');
    const { readRegularFile } = await import('./core-fs.js');
    const event = JSON.parse(readRegularFile(args['--event'],8192).toString('utf8').replace(/^\uFEFF/,''));
    console.log(JSON.stringify(await applyPolicyChange(vault(target),args['--policy'],event)));
  } else if (command === 'mtd-init') {
    const { configureRotation } = await import('./security.js');
    const args = options(rest, ['--policy', '--profiles', '--interval', '--event-key']);
    console.log(JSON.stringify(await configureRotation(vault(target), {
      policy: args['--policy'], profiles: args['--profiles'].split(','),
      intervalSeconds: Number(args['--interval']), eventPublicKey: args['--event-key'],
    })));
  } else if (command === 'mtd-status' || command === 'mtd-tick') {
    const { rotationStatus, tick } = await import('./security.js');
    const { readRegularFile } = await import('./core-fs.js');
    const args = options(rest, [], command === 'mtd-tick' ? ['--event'] : []);
    const event = args['--event'] ? JSON.parse(readRegularFile(args['--event'], 8192).toString('utf8')) : undefined;
    console.log(JSON.stringify(command === 'mtd-status' ? await rotationStatus(vault(target)) : await tick(vault(target), event)));
  } else if (command === 'vault-preview') {
    const { previewManaged } = await import('./security.js');
    const args = options(rest, ['--vault', '--policy'], ['--profile']);
    const report = await previewManaged(vault(args['--vault']), { input: target, policy: args['--policy'], profile: args['--profile'] });
    console.log(JSON.stringify(report));
    if (report.blocked.length) process.exitCode = 2;
  } else if (command === 'vault-build') {
    const { buildManaged } = await import('./security.js');
    const args = options(rest, ['--vault', '--policy', '--plan-id', '--out'], ['--profile']);
    console.log(JSON.stringify(await buildManaged(vault(args['--vault']), {
      input: target, policy: args['--policy'], profile: args['--profile'], out: args['--out'], planId: args['--plan-id'],
    })));
  } else if (command === 'vault-verify') {
    const { verifyManaged } = await import('./security.js');
    const args = options(rest, ['--vault', '--id']);
    console.log(JSON.stringify(await verifyManaged(vault(args['--vault']), target, args['--id'])));
  } else if (command === 'formats') {
    options(rest, []);
    const { formats } = await import('./formats.js');
    const report = await formats(target);
    console.log(JSON.stringify(report));
    if (report.some(file => file.mismatch)) process.exitCode = 2;
  } else if (command === 'inspect') {
    options(rest, []);
    const result = await inspectRelease(target);
    console.log(JSON.stringify(result, null, 2));
    if (result.findings.length) process.exitCode = 2;
  } else if (command === 'preview' || command === 'lint') {
    const sarif = command === 'lint' && rest.includes('--sarif');
    if (sarif) rest.splice(rest.indexOf('--sarif'), 1);
    const args = options(rest, ['--policy'], ['--profile']);
    const result = await preview({ input: target, policy: args['--policy'], profile: args['--profile'] });
    const report = sarif ? {
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'IFLA' } }, results: result.blocked.map(({ path, reason }) => ({
        ruleId: reason, level: 'error', message: { text: 'Blocked by IFLA policy (' + reason + ')' },
        locations: [{ physicalLocation: { artifactLocation: { uri: path.split('/').map(encodeURIComponent).join('/') } } }],
      })) }],
    } : result;
    console.log(JSON.stringify(report, null, 2));
    if (result.blocked.length) process.exitCode = 2;
  } else if (command === 'build') {
    const args = options(rest, ['--policy', '--plan-id', '--out', '--signing-key'], ['--profile']);
    const result = await build({ input: target, profile: args['--profile'], policy: args['--policy'], planId: args['--plan-id'], out: args['--out'], signingKey: args['--signing-key'] });
    console.log(JSON.stringify(result, null, 2));
  } else if (command === 'run') {
    const args = options(rest, ['--public-key', '--electron'], ['--interval-ms']);
    const { runVerified } = await import('./runtime.js');
    const controller = new AbortController();
    const cancel = () => controller.abort();
    process.once('SIGINT', cancel);
    process.once('SIGTERM', cancel);
    try {
      const report = await runVerified({ output: target, electron: args['--electron'], publicKey: args['--public-key'],
        intervalMs: Number(args['--interval-ms'] ?? 5000), signal: controller.signal });
      console.log(JSON.stringify(report));
    } finally {
      process.off('SIGINT', cancel);
      process.off('SIGTERM', cancel);
    }
  } else if (command === 'review' || command === 'verify-plan') {
    const args = options(rest, command === 'review' ? ['--policy'] : ['--policy','--public-key','--output'], ['--profile']);
    const { reviewRelease, verifyPlan } = await import('./reports.js');
    const config = { input:target, policy:args['--policy'], profile:args['--profile'] };
    const result = command === 'review' ? await reviewRelease(config)
      : await verifyPlan({ ...config, output:args['--output'], publicKey:args['--public-key'] });
    console.log(JSON.stringify(result,null,2));
    if ('allowed' in result ? !result.allowed : !result.matches) process.exitCode = 2;
  } else if (command === 'compare' || command === 'restore') {
    const args = command === 'compare' ? options(rest,['--public-key','--previous'],['--previous-key']) : options(rest,['--public-key','--out']);
    const { compareSigned, restoreSigned } = await import('./reports.js');
    const current = { output:target, publicKey:args['--public-key'] };
    const result = command === 'compare' ? await compareSigned({ output:args['--previous'], publicKey:args['--previous-key'] ?? current.publicKey },current)
      : await restoreSigned({ ...current,out:args['--out'] });
    console.log(JSON.stringify(result,null,2));
  } else if (command === 'bench-report') {
    const { benchmarkReport, benchmarkMarkdown } = await import('./benchmark.js');
    if (rest.length && (rest.length !== 1 || rest[0] !== '--markdown')) throw new Error(usage);
    const report = benchmarkReport(target);
    console.log(rest.length ? benchmarkMarkdown(report) : JSON.stringify(report,null,2));
  } else if (command === 'integrity') {
    const args = options(rest, ['--public-key']);
    const { integrityReport } = await import('./core.js');
    const report = await integrityReport({ output: target, publicKey: args['--public-key'] });
    console.log(JSON.stringify(report, null, 2));
    if (!report.valid) process.exitCode = 2;
  } else if (command === 'verify') {
    const args = options(rest, ['--public-key'], ['--asar']);
    const result = await verify({ output: target, publicKey: args['--public-key'], asar: args['--asar'] });
    console.log(JSON.stringify(result, null, 2));
  } else if (command === 'serve') {
    const args=options(rest,['--port']);
    if (!/^[1-9]\d{0,4}$/.test(args['--port'])) throw new Error('Invalid port');
    const {serveRepository}=await import('./serve.js');
    const server=await serveRepository(target,Number(args['--port']));
    console.log(JSON.stringify({url:'http://127.0.0.1:'+args['--port']+'/'}));
    const stop=()=>server.close();
    process.once('SIGINT',stop);
    process.once('SIGTERM',stop);
  } else if (command === 'repository') {
    const args = options(rest, ['--out', '--version', '--expires', '--public-key', '--update-key'], ['--root-key', '--trusted-root']);
    const { createRepository } = await import('./repository.js');
    const result = await createRepository({
      output: target, repository: args['--out'], version: Number(args['--version']), expires: args['--expires'],
      publicKey: args['--public-key'], updateKey: args['--update-key'],
      rootKey: args['--root-key'], trustedRoot: args['--trusted-root'],
    });
    console.log(JSON.stringify(result));
  } else if (command === 'update') {
    const args = options(rest, ['--url', '--trusted-root', '--public-key', '--health']);
    const { installUpdate } = await import('./updates.js');
    const { execFile } = await import('node:child_process');
    const { promisify } = await import('node:util');
    const { resolve } = await import('node:path');
    const executable = resolve(args['--health']);
    const result = await installUpdate({
      store: target, baseUrl: args['--url'], publicKey: args['--public-key'], trustedRoot: args['--trusted-root'],
      async healthCheck({ output }) {
        await promisify(execFile)(executable, [output], { timeout: 30000, windowsHide: true });
        return true;
      },
    });
    console.log(JSON.stringify(result));
  } else if (command === 'current' || command === 'rollback' || command === 'history') {
    const args = options(rest, command === 'history' ? [] : ['--public-key'], command === 'rollback' ? ['--version'] : []);
    const { currentRelease, rollback, releaseHistory } = await import('./updates.js');
    const store = { store: target, publicKey: args['--public-key'] };
    const result = command === 'rollback'
      ? await rollback({ ...store, version: args['--version'] ? Number(args['--version']) : undefined })
      : command === 'history' ? await releaseHistory(store) : await currentRelease(store);
    console.log(JSON.stringify(result));
  } else {
    throw new Error(usage);
  }
}

main().catch((error: unknown) => {
  console.error(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
  process.exitCode = 1;
});
