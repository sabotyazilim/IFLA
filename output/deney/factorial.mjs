import {rollup} from 'rollup';
import {preview,build,verify} from 'ifla';
import {mkdtemp,writeFile,readFile,readdir,cp,rm} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import electron from 'electron';
const base=await mkdtemp(join(tmpdir(),'ifla-factor-'));
const markers=['DEMO_INTERNAL_COST_817','DEMO_PRIVATE_NOTE_493'];
const input=join(base,'app'),src=join(base,'source.js'),signingKey=join(base,'key.pem'),publicKey=join(base,'pub.pem');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const inspect=async dir=>{
 const files=await readdir(dir);
 const entries=await Promise.all(files.map(async f=>[f,await readFile(join(dir,f))]));
 return {foundIn:markers.map(marker=>entries.filter(([f,b])=>b.includes(marker)).map(([f])=>f)),hashes:Object.fromEntries(entries.map(([f,b])=>[f,digest(b)]))};
};
try{
 await cp('examples/electron-app',input,{recursive:true});
 await writeFile(src,'// '+markers[0]+'\ndocument.querySelector("#result").textContent = "Electron application ready";\n');
 await writeFile(join(input,'build-notes.txt'),markers[1]);
 const html=join(input,'index.html');
 await writeFile(html,(await readFile(html,'utf8')).replace('Electron application ready</p>', '</p><script src="./renderer.js"></script>'));
 const bundle=await rollup({input:src});
 try{await bundle.write({file:join(input,'renderer.js'),format:'iife',sourcemap:'hidden'})}finally{await bundle.close()}
 const keys=generateKeyPairSync('ed25519');
 await writeFile(signingKey,keys.privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
 await writeFile(publicKey,keys.publicKey.export({format:'pem',type:'spki'}));
 const before=await inspect(input),results=[];
 const short=JSON.parse(await readFile('bench/short.json','utf8'));
 assert.equal(before.hashes['renderer.js'],short.rows[0].rendererDigest);
 for(let n=0;n<8;n++){
  const redactSensitiveComments=!!(n&4),removeMap=!!(n&2),removeNote=!!(n&1);
  const remove=[...(removeMap?['renderer.js.map']:[]),...(removeNote?['build-notes.txt']:[])];
  const policy=join(base,n+'.json'),out=join(base,'out-'+n);
  await writeFile(policy,JSON.stringify({version:2,active:'release',profiles:{release:{remove,redactSensitiveComments}}}));
  const {planId,blocked,redacted}=await preview({input,policy});
  const row={n,redactSensitiveComments,removeMap,removeNote,blocked,redacted};
  const make=()=>build({input,policy,planId,signingKey,out});
  if(blocked.length){
    await assert.rejects(make,/blocks/);
    assert.equal(existsSync(out),false);
    row.noOutput=true;
  }else{
    await make();
    await verify({output:out,publicKey});
    const app=join(out,'app');
    const {foundIn,hashes}=await inspect(app);
    assert.equal(hashes['renderer.js'],short.rows[2].rendererDigest);
    const env={...process.env};delete env.ELECTRON_RUN_AS_NODE;
    const {stdout}=await promisify(execFile)(electron,[app],{windowsHide:true,env,timeout:15000});
    assert.ok(stdout.includes('IFLA_EXAMPLE:Electron application ready'));
    Object.assign(row,{foundIn,verified:true,screenOK:true});
  }
  assert.deepEqual(await inspect(input),before);
  results.push(row);
 }
 console.log(JSON.stringify({before,results},null,2));
 await writeFile('output/deney/factorial-repeat.json',JSON.stringify({before,results},null,2));
}finally{await rm(base,{force:true,recursive:true,maxRetries:3})}

