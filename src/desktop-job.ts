import { build, integrityReport, inspectRelease, reviewRelease } from './index.js';

// Electron's virtual archive overlay must not intercept raw file operations in this isolated worker.
process.noAsar = true;
process.parentPort.once('message',async ({data})=>{
  try {
    const {kind,input,policy,out,key,planId}=data;
    let result;
    if (kind==='inspect') {
      const {files,findings}=await inspectRelease(input);
      result={kind,files:files.length,bytes:files.reduce((n,f)=>n+f.size,0),count:findings.length,items:findings.slice(0,500)};
    } else if (kind==='review') {
      const r=await reviewRelease({input,policy});
      const items=[...r.blocked,...r.changes,...r.remaining];
      result={kind,planId:r.planId,allowed:r.allowed,files:r.planned.files,bytes:r.planned.bytes,count:items.length,items:items.slice(0,500)};
    } else if (kind==='build') {
      const built=await build({input,policy,out,signingKey:key,planId});
      result={kind,files:built.files,out:built.out};
    } else if (kind==='verify') {
      const r=await integrityReport({output:out,publicKey:key});
      result={kind,valid:r.valid,files:r.files.verified,bytes:r.bytes.verified,count:r.issues.length,items:r.issues.slice(0,500)};
    } else throw new Error();
    process.parentPort.postMessage({ok:true,result});
  } catch { process.parentPort.postMessage({ok:false}); }
});
