import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, rm, readFile,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {initializeWindowsVault,windowsVault} from 'ifla/os-key';
import {listKeys,rotateKey} from 'ifla/security';

test('DPAPI protects the master key and rejects damaged bindings', {skip:process.platform!=='win32',timeout:60000},async t=>{
  const dir=await mkdtemp(join(tmpdir(),'ifla-os-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const initial=await initializeWindowsVault(dir);
  const vault=windowsVault(dir);
  await assert.rejects(initializeWindowsVault(dir),/exists/);
  assert.equal((await listKeys(vault)).active,initial.id);
  const next=await rotateKey(vault);
  assert.notEqual(next.id,initial.id);
  const path=join(dir,'master.dpapi');
  const blob=await readFile(path);
  assert.ok(!blob.includes(await vault.masterKey()));
  blob[42]^=1;
  await writeFile(path,blob);
  await assert.rejects(listKeys(vault),/DPAPI/);
  blob[42]^=1;
  blob[blob.length-1]^=1;
  await writeFile(path,blob);
  await assert.rejects(listKeys(vault),/DPAPI/);
});
