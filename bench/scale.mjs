import {generateKeyPairSync} from 'node:crypto';
import * as fs from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';
import {createPackage} from '@electron/asar';
import {preview,build,verify,integrityReport} from '../dist/core.js';

const root=await fs.mkdtemp(join(tmpdir(),'ifla-scale-'));
const result={platform:process.platform,arch:process.arch,node:process.version,generatedFiles:1000,bytesPerFile:16384,runs:[]};
async function measure(run,name,fn){
  let peak=process.memoryUsage.rss();
  const sample=()=>{peak=Math.max(peak,process.memoryUsage.rss())};
  const timer=setInterval(sample,10);
  const start=performance.now(),cpu=process.cpuUsage();
  try{return await fn()}
  finally{
    clearInterval(timer);
    const used=process.cpuUsage(cpu);
    sample();
    run[name]={elapsedMs:Math.round(performance.now()-start),cpuMs:Math.round((used.user+used.system)/1000),sampledRssBytes:peak};
  }
}
try {
  const dir=join(root,'input'),asar=join(root,'input.asar'),policy=resolve('examples/profiles.json');
  const signingKey=join(root,'key'), publicKey=join(root,'pub');
  const keys=generateKeyPairSync('ed25519');
  await fs.writeFile(signingKey,keys.privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
  await fs.writeFile(publicKey,keys.publicKey.export({format:'pem',type:'spki'}));
  await fs.cp(resolve('examples/electron-app'),dir,{recursive:true});
  for(let i=0;i<result.generatedFiles;i++)
    await fs.writeFile(join(dir,i+'.txt'),String(i).padEnd(result.bytesPerFile,'x'));
  await createPackage(dir,asar);
  for(let round=1;round<=3;round++) for(const input of round%2?[dir,asar]:[asar,dir]){
    const format=input===dir?'directory':'asar',run={round,format};
    const out=join(root,format+round);
    const plan=await measure(run,'preview',()=>preview({input,policy}));
    assert.deepEqual(plan.blocked,[]);
    assert.deepEqual(plan.remove,['build-notes.txt']);
    await measure(run,'build',()=>build({input,policy,planId:plan.planId,out,signingKey}));
    const output={output:out,publicKey};
    await measure(run,'verify',()=>verify(output));
    const target=join(out,'app',input===dir?'0.txt':'app.asar');
    await fs.appendFile(target,'changed');
    assert.equal((await integrityReport(output)).valid,false);
    assert.equal((await preview({input,policy})).planId,plan.planId);
    result.runs.push({...run,detectedChange:true,sourcePlanUnchanged:true});
    console.log(run);
  }
  await fs.writeFile('bench/scale.json',JSON.stringify(result,null,2)+'\n');
} finally {await fs.rm(root,{recursive:true,force:true,maxRetries:3})}
