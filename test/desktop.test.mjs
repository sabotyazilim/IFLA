import {test} from 'node:test';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import electron from 'electron';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';

test('desktop isolates renderer, previews, confirms signing and detects tampering', async t=>{
  const root=await mkdtemp(join(tmpdir(),'ifla-ui-'));
  t.after(()=>rm(root,{recursive:true,force:true,maxRetries:4}));
  const env={...process.env};
  delete env.ELECTRON_RUN_AS_NODE;
  await promisify(execFile)(electron,[resolve('test/window.cjs'),root],{env,timeout:45000,windowsHide:true});
});
