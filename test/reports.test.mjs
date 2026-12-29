import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, rm, writeFile, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { createPackage } from '@electron/asar';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { compareSigned, verifyPlan, restoreSigned, reviewRelease, build, preview, benchmarkReport } from 'ifla';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(),'ifla-report-'));
  t.after(()=>rm(root,{ recursive:true,force:true }));
  const pair = generateKeyPairSync('ed25519');
  const publicKey=join(root,'public'), signingKey=join(root,'private'), input=join(root,'source');
  await writeFile(publicKey,pair.publicKey.export({type:'spki', format:'pem'}));
  await writeFile(signingKey,pair.privateKey.export({type:'pkcs8', format:'pem'}));
  await cp('examples/electron-app',input,{recursive:true});
  const policy=resolve('examples/profiles.json');
  const publish=async (name,src=input)=>{
    const out=join(root,name);
    const {planId}=await preview({ input:src,policy });
    await build({ input:src,policy,planId,out,signingKey });
    return { output:out, publicKey };
  };
  return { root, input, policy, publish };
}

test('release drift, trusted recovery and ASAR equivalence are checked independently', async t=>{
  const { root,input,policy,publish }=await fixture(t);
  const a=await publish('a');
  const review=await reviewRelease({input,policy});
  assert.equal(review.changes[0].kind,'removed');
  assert.equal((await verifyPlan({...a,input,policy})).matches,true);
  await writeFile(join(input,'x.txt'),'v2');
  const b=await publish('b');
  assert.equal((await verifyPlan({...a,input,policy})).matches,false);
  assert.deepEqual((await compareSigned(a,b)).counts,{ added:1 });
  const archive=join(root,'app.asar');
  await createPackage(input,archive);
  const packed=await publish('packed',archive);
  assert.ok((await verifyPlan({...packed,input:archive,policy})).matches);
  const out=join(root,'restored');
  await restoreSigned({...a,out});
  assert.deepEqual((await compareSigned(a,{...a,output:out})).changes,[]);
  await assert.rejects(restoreSigned({...a,out}), /exists/);
  await writeFile(join(a.output,'app','main.cjs'),'tampered');
  await assert.rejects(compareSigned(a,b),/manifest/);
  const broken=join(root,'broken');
  await assert.rejects(restoreSigned({...a,out:broken}),/manifest/);
  await assert.rejects(stat(broken),{code:'ENOENT'});
});

test('full stdio registry checks pinned release, side data and recorded benchmark',async t=>{
  const { input,policy,publish }=await fixture(t);
  const a=await publish('a');
  await writeFile(join(input,'a.wasm'),Buffer.from('0061736d01000000','hex'));
  const b=await publish('b');
  const client=new Client({ name:'ifla-test-reports',version:'1' });
  t.after(()=>client.close());
  const {agentConfig}=await import('ifla/mcp');
  const config=JSON.parse(agentConfig('vscode',{input,policy,...b,previous:a.output,evidence:'bench'}));
  await client.connect(new StdioClientTransport(config.servers.ifla));
  const tools=(await client.listTools()).tools;
  assert.equal(tools.length,31);
  const results={};
  for(const tool of tools){
    if(tool.name==='ifla_run_lookup') continue;
    assert.equal(tool.annotations.readOnlyHint,true);
    const result=await client.callTool({ name:tool.name,arguments:{} });
    assert.ok(!result.isError,tool.name);
    results[tool.name]=JSON.parse(result.content[0].text);
  }
  const prompts=(await client.listPrompts()).prompts;
  const required={
    'ifla-audit':'ifla_inspect_release','ifla-protect':'ifla_preview',
    'ifla-policy':'ifla_profile_matrix','ifla-integrity':'ifla_lint_integrity_coverage',
    'ifla-release':'ifla_verify_plan','ifla-recovery':'ifla_compare_signed',
    'ifla-benchmark':'ifla_benchmark_report'
  };
  assert.deepEqual(prompts.map(p=>p.name).sort(),Object.keys(required).sort());
  for(const {name,description} of prompts){
    const {messages}=await client.getPrompt({name});
    assert.equal(messages.length,1);
    const text=messages[0].content.text;
    const source=(await readFile(join('skills',name,'SKILL.md'),'utf8')).replaceAll('\r\n','\n');
    assert.ok(source.includes('description: '+description+'\n'));
    assert.ok(text.startsWith(source.split('\n---\n')[1].trim()));
    const calls=new Set(text.match(/\bifla_[a-z_]+\b/g));
    assert.ok(calls.has(required[name]),name);
    for(const call of calls) assert.ok(Object.hasOwn(results,call),name+' '+call);
  }
  await assert.rejects(client.getPrompt({name:'../unknown'}));
  assert.equal(results.ifla_verify_plan.matches,true);
  assert.equal(results.ifla_compare_signed.counts.added,1);
  assert.equal(results.ifla_benchmark_report.rows.length,3);
  assert.equal(results.ifla_wasm_interfaces.items[0].status,'valid');
  assert.equal(results.ifla_plan_drift.changed,false);
  await writeFile(join(input,'y.txt'),'different');
  const result=await client.callTool({name:'ifla_plan_drift',arguments:{}});
  assert.equal(JSON.parse(result.content[0].text).changed,true);
  await writeFile(join(b.output,'app','main.cjs'),'tampered');
  const coverage=await client.callTool({name:'ifla_lint_integrity_coverage',arguments:{}});
  assert.equal(JSON.parse(coverage.content[0].text).valid,false);
  for(const name of ['ifla_compare_signed','ifla_verify_plan'])
    assert.equal((await client.callTool({name,arguments:{}})).isError,true);
});

test('benchmark report rejects evidence mixed between builds', async t=>{
  const root=await mkdtemp(join(tmpdir(),'ifla-evidence-'));
  t.after(()=>rm(root,{ recursive:true,force:true }));
  for(const name of ['short','soak','models']) await cp('bench/'+name+'.json',join(root,name+'.json'));
  const report=benchmarkReport(root);
  assert.equal(report.rows[2].totalCpuMs,report.rows[2].cpuMs+report.rows[2].supervisorCpuMs);
  const path=join(root,'models.json');
  const data=JSON.parse(await readFile(path,'utf8'));
  data.rows[0].rendererDigest='0'.repeat(64);
  await writeFile(path,JSON.stringify(data));
  assert.throws(()=>benchmarkReport(root),/Inconsistent/);
});
