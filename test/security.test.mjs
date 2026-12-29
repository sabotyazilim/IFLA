import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { preview } from 'ifla';
import { configureRotation, rotationStatus, tick, accessToken, authorize, previewManaged, initializeVault, rotateKey, revokeKey, listKeys, buildManaged, verifyManaged } from 'ifla/security';

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'ifla-vault-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const secret = randomBytes(32);
  const vault = { directory, masterKey: async () => secret };
  const initial = await initializeVault(vault);
  return { directory, vault, initial };
}

test('vault rotation retains public history, revocation blocks trust and replaces active key', async t => {
  const { directory, vault, initial } = await fixture(t);
  await assert.rejects(initializeVault(vault), /already/);
  const input = resolve('examples/electron-app');
  const policy = resolve('examples/profiles.json');
  const { planId } = await preview({ input, policy });
  const out = join(directory, 'output');
  const built = await buildManaged(vault, { input, policy, planId, out });
  assert.equal(initial.id, built.id);
  const second = await rotateKey(vault);
  assert.notEqual(initial.id, second.id);
  await verifyManaged(vault, out, initial.id);
  await assert.rejects(verifyManaged(vault, out, second.id), /signature/);
  await revokeKey(vault, initial.id);
  await assert.rejects(verifyManaged(vault, out, initial.id), /revoked/);
  const changed = await revokeKey(vault, second.id);
  assert.notEqual(changed.active, second.id);
  const status = await listKeys(vault);
  assert.equal(status.keys.length, 3);
  assert.ok(!JSON.stringify(status).includes('PRIVATE KEY'));
  assert.ok(!(await readFile(join(directory, 'vault.sqlite'))).includes('PRIVATE KEY'));
});

test('vault rejects wrong master key and damaged authenticated ciphertext', async t => {
  const { directory, vault } = await fixture(t);
  await assert.rejects(listKeys({ directory, masterKey: async () => randomBytes(32) }));
  const db = new DatabaseSync(join(directory, 'vault.sqlite'));
  try {
    const data = db.prepare('SELECT data FROM vault').get().data;
    data[30] ^= 1;
    db.prepare('UPDATE vault SET data = ?').run(data);
  } finally { db.close(); }
  await assert.rejects(rotateKey(vault));
});

test('MTD binds builds, expiry, credentials and authenticated events to the same generation', async t => {
  const { vault, initial, directory } = await fixture(t);
  const root = await mkdtemp(join(tmpdir(), 'ifla-authority-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const eventPublicKey = join(root, 'event.pem');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  await writeFile(eventPublicKey, publicKey.export({ type: 'spki', format: 'pem' }));
  const input = resolve('examples/electron-app');
  const policy = resolve('examples/profiles.json');
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const plan = { policy, profiles: ['release', 'development'], intervalSeconds: 60, eventPublicKey };
  await assert.rejects(configureRotation(vault, { ...plan, profiles: ['bad'] }));
  const first = await configureRotation(vault, plan);
  const token = await accessToken(vault);
  assert.equal(await authorize(vault, token), true);
  assert.ok(!JSON.stringify(first).includes(token));
  const { planId } = await previewManaged(vault, { input, policy });
  const changed = join(root, 'changed.json');
  await writeFile(changed, (await readFile(policy, 'utf8')) + ' ');
  await assert.rejects(previewManaged(vault, { input, policy: changed }), /hash mismatch/);
  await assert.rejects(previewManaged(vault, { input, policy, profile: 'development' }), /profile/);
  assert.equal((await tick(vault)).changed, false);
  now += 60000;
  assert.equal(await authorize(vault, token), false);
  await assert.rejects(previewManaged(vault, { input, policy }), /due/);
  const second = await tick(vault);
  assert.equal(second.profile, 'development');
  assert.notEqual(second.keyId, initial.id);
  assert.equal(await authorize(vault, token), false);
  const signed = issuedAt => {
    const payload = JSON.stringify({ type: 'ifla.rotate.v1', instance: first.instance, generation: 1, issuedAt });
    return { payload, signature: sign(null, Buffer.from(payload), privateKey).toString('base64') };
  };
  const event = signed(now);
  await assert.rejects(tick(vault, { ...event, payload: event.payload + ' ' }), /signature/);
  await assert.rejects(tick(vault, signed(now - 300001)), /Stale/);
  assert.equal((await rotationStatus(vault)).generation, 1);
  const third = await tick(vault, event);
  assert.equal(third.profile, 'release');
  await assert.rejects(tick(vault, event), /Stale/);
  const out = join(directory, 'built');
  await assert.rejects(buildManaged(vault, { input, policy, out, planId }), /stale/);
  const fresh = await previewManaged(vault, { input, policy });
  await buildManaged(vault, { input, policy, out, planId: fresh.planId });
  await verifyManaged(vault, out, third.keyId);
});

test('CLI rewrap preserves signatures and rejects old master keys', async t => {
  const { vault, directory, initial } = await fixture(t);
  const old = Buffer.from(await vault.masterKey()).toString('base64');
  const next = randomBytes(32).toString('base64');
  function cli(master, ...args) {
    const result = execFileSync(process.execPath, ['dist/cli.js', ...args], {
      env: { ...process.env, IFLA_MASTER_KEY: master, IFLA_NEXT_MASTER_KEY: next },
      encoding: 'utf8', stdio: 'pipe',
    });
    assert.ok(!result.includes(master) && !result.includes(next));
    return JSON.parse(result);
  }
  const args = ['examples/electron-app', '--vault', directory, '--policy', 'examples/profiles.json'];
  const { planId } = cli(old, 'vault-preview', ...args);
  const output = join(directory, 'release');
  cli(old, 'vault-build', ...args, '--plan-id', planId, '--out', output);
  assert.equal(cli(old, 'key-rewrap', directory).active, initial.id);
  assert.throws(() => cli(old, 'key-list', directory));
  assert.throws(() => cli(next, 'key-rewrap', directory));
  assert.equal(cli(next, 'vault-verify', output, '--vault', directory, '--id', initial.id).id, initial.id);
});

test('scheduler runs unattended and signed policy transitions bind generation and content', { timeout:10000 }, async t=>{
  const { watchRotation,signPolicyChange,applyPolicyChange } = await import('ifla/security');
  const { vault } = await fixture(t);
  const dir = await mkdtemp(join(tmpdir(),'ifla-policy-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const keys = generateKeyPairSync('ed25519');
  const pub=join(dir,'event.pub'), key=join(dir,'event.key'), policy=join(dir,'next.json');
  await writeFile(pub,keys.publicKey.export({type:'spki',format:'pem'}));
  await writeFile(key,keys.privateKey.export({type:'pkcs8',format:'pem'}));
  const options={input:resolve('examples/electron-app'),policy:resolve('examples/profiles.json')};
  const start=await configureRotation(vault,{policy:options.policy,intervalSeconds:2,profiles:['release'],eventPublicKey:pub});
  const stop=new AbortController();
  t.after(()=>stop.abort());
  let changes=0;
  await watchRotation(vault,{signal:stop.signal,onChange:r=>{ assert.equal(r.generation,1); changes++; stop.abort(); }});
  assert.equal(changes,1);
  const token=await accessToken(vault);
  const v2={version:2,active:'release',profiles:{release:{denyPaths:['index.html']}}};
  await writeFile(policy,JSON.stringify(v2));
  const event=signPolicyChange(policy,start.instance,1,key);
  await assert.rejects(tick(vault,event));
  await writeFile(policy,JSON.stringify(v2)+' ');
  await assert.rejects(applyPolicyChange(vault,policy,event),/digest/);
  assert.equal((await rotationStatus(vault)).generation,1);
  await writeFile(policy,JSON.stringify(v2));
  const status=await applyPolicyChange(vault,policy,event);
  assert.equal(status.generation,2);
  assert.equal(await authorize(vault,token),false);
  await assert.rejects(applyPolicyChange(vault,policy,event),/Stale/);
  await assert.rejects(previewManaged(vault,options),/hash mismatch/);
  assert.equal((await previewManaged(vault,{...options,policy})).blocked[0].path,'index.html');
});
