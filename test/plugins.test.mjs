import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {preview,build} from 'ifla';
import {definePlugin} from 'ifla/plugins';

test('plugin SDK enforces pinned checks against retained files and fails closed', async t=>{
  const root=await mkdtemp(join(tmpdir(),'ifla-plugins-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const policy=join(root,'policy.json');
  const configure=plugins=>writeFile(policy,JSON.stringify({version:2,active:'prod',profiles:{prod:{remove:['build-notes.txt'],plugins}}}));
  const opts={input:'examples/electron-app',policy};
  const spec={id:'release',version:'1.0.0',type:'custom'};
  await configure([spec]);
  await assert.rejects(preview(opts),/Missing/);
  const plugin=definePlugin({...spec,check(files){
    assert.ok(Object.isFrozen(files) && Object.isFrozen(files[0]));
    assert.ok(!files.some(f=>f.path==='build-notes.txt'));
    return ['main.cjs'];
  }});
  const plan=await preview({...opts,plugins:[plugin]});
  assert.equal(plan.blocked[0].plugin,'release');
  await assert.rejects(build({...opts,plugins:[plugin],planId:plan.planId,out:join(root,'out'),signingKey:'missing'}),/blocks/);
  await assert.rejects(preview({...opts,plugins:[{...plugin,check(){throw new Error('private');}}]}),/Security plugin failed: release$/);
  await configure([spec,spec]);
  await assert.rejects(preview(opts),/duplicate/);
  await configure([{...spec,type:'budget',maxFiles:3}]);
  assert.deepEqual((await preview(opts)).blocked,[]);
  await configure([{...spec,type:'budget',maxBytes:1}]);
  assert.equal((await preview(opts)).blocked.length,1);
  await configure([{...spec,type:'require-digest',path:'main.cjs',sha256:'0'.repeat(64)}]);
  assert.equal((await preview(opts)).blocked.length,1);
});
