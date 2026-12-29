import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { generateKeyPairSync } from 'node:crypto';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createPackageWithOptions, extractFile } from '@electron/asar';
import { preview, build, verify } from 'ifla';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'ifla-clean-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root,'source');
  await cp('examples/electron-app',input,{recursive:true});
  const pair = generateKeyPairSync('ed25519');
  const signingKey = join(root,'key');
  const publicKey = join(root,'key.pub');
  const policy = join(root,'policy.json');
  await writeFile(signingKey,pair.privateKey.export({type:'pkcs8',format:'pem'}));
  await writeFile(publicKey,pair.publicKey.export({type:'spki',format:'pem'}));
  const configure = rules => writeFile(policy,JSON.stringify({version:2,active:'release',profiles:{release:rules}}));
  async function publish(path,name) {
    const out = join(root,name);
    const plan = await preview({input:path,policy});
    assert.deepEqual(plan.blocked,[]);
    await build({input:path,policy,signingKey,out,planId:plan.planId});
    await verify({output:out,publicKey});
    return { plan, app:join(out,'app') };
  }
  return { root,input,policy,configure,publish };
}

test('directory and ASAR remove only selected metadata, including unpacked WASM', async t => {
  const { root,input,configure,publish } = await fixture(t);
  const cleanModule = Buffer.from('0061736d010000000005046b656570','hex');
  const wasm = Buffer.concat([cleanModule,Buffer.from([0,13,11]),Buffer.from('.debug_info!')]);
  assert.ok(WebAssembly.validate(wasm));
  const map = {version:3,sections:[{offset:{line:0,column:0},map:{version:3,sources:['a.js'],names:[],mappings:'',sourcesContent:['secret']}}]};
  await writeFile(join(input,'a.js.map'),JSON.stringify(map));
  await writeFile(join(input,'a.wasm'),wasm);
  await writeFile(join(input,'a.js'),'const x = 1;\n//# sourceMappingURL=a.js.map\n');
  await configure({stripMetadata:['a.js','a.js.map','a.wasm'], blockFindings:['embedded-source','debug-metadata','mapping-url']});
  const packed = join(root,'input.asar');
  await createPackageWithOptions(input,packed,{unpack:'**/a.wasm'});
  for (const path of [input,packed]) {
    const { plan, app } = await publish(path,path === input ? 'dir' : 'packed');
    assert.deepEqual(plan.metadataCleaned,['a.js','a.js.map','a.wasm']);
    const get = name => path === input ? readFile(join(app,name)) : extractFile(join(app,'app.asar'),name);
    assert.deepEqual(await get('a.wasm'),cleanModule);
    assert.ok(!(await get('a.js.map')).includes('sourcesContent'));
    assert.ok(!(await get('a.js')).includes('sourceMappingURL'));
  }
  assert.deepEqual(await readFile(join(input,'a.wasm')),wasm);
});

test('signed single-file output keeps JS strings and rejects retained server-only logic', async t => {
  const { input,configure,publish,policy } = await fixture(t);
  const path = join(input,'mod.mjs');
  const source = 'export const x = "//# sourceMappingURL=literal";\n//# sourceMappingURL=a.map';
  await writeFile(path,source);
  await configure({stripMetadata:['mod.mjs'],serverOnlyTerms:['localOnlyFormula']});
  const {app} = await publish(path,'single');
  const cleaned = await readFile(join(app,'mod.mjs'),'utf8');
  assert.ok(cleaned.includes('literal') && !cleaned.includes('a.map'));
  assert.equal(await readFile(path,'utf8'),source);
  await writeFile(path,source + '\nfunction LocalOnlyFormula(){}');
  const plan = await preview({ input:path,policy });
  assert.equal(plan.blocked[0].reason,'serverOnly');
  assert.doesNotMatch(JSON.stringify(plan),/formula/i);
  await configure({stripMetadata:['missing.js']});
  await assert.rejects(preview({input:path,policy}), /retained/);
});

test('automatic discovery refuses ambiguity and a disguised binary is blocked by format', async t=>{
  const { autoPreview } = await import('ifla');
  const { root,input,configure,policy } = await fixture(t);
  await writeFile(join(input,'data.bin'),Buffer.from('0061736d01000000','hex'));
  await configure({denyFormats:['wasm']});
  const report = await autoPreview(root,policy);
  assert.deepEqual(report.blocked,[{path:'data.bin',reason:'denyFormat'}]);
  await writeFile(join(root,'other.asar'),'fake');
  await assert.rejects(autoPreview(root,policy),/single package/);
  await configure({denyFormats:['unsupported-format']});
  await assert.rejects(preview({input,policy}),/Unknown denied format/);
});

test('SQLite projection rebuilds a minimal public database without hidden rows or triggers', async t=>{
  const {DatabaseSync}=await import('node:sqlite');
  const {root,configure,publish}=await fixture(t);
  const file=join(root,'data.sqlite');
  const db=new DatabaseSync(file);
  db.exec("CREATE TABLE things(id INTEGER, name TEXT, cost REAL); INSERT INTO things VALUES (1,'lamp',123.4); CREATE TABLE secret(note TEXT); INSERT INTO secret VALUES ('PRIVATE-NOTE');");
  db.close();
  const before=await readFile(file);
  await configure({projections:[{path:'data.sqlite',type:'sqlite',tables:[{name:'things',columns:['id','name']}]}]});
  const {app,plan}=await publish(file,'sql');
  assert.deepEqual(plan.projected,['data.sqlite']);
  const copy=join(app,'data.sqlite');
  assert.ok(!(await readFile(copy)).includes('PRIVATE-NOTE'));
  const result=new DatabaseSync(copy,{readOnly:true});
  try{
    assert.deepEqual({...result.prepare('SELECT * FROM things').get()},{id:1,name:'lamp'});
    assert.throws(()=>result.prepare('SELECT * FROM secret'));
    assert.throws(()=>result.prepare('SELECT cost FROM things'));
  }finally{result.close();}
  assert.deepEqual(await readFile(file),before);
});

test('ZIP selection copies only approved files, validates CRC and refuses absent members',async t=>{
  const {crc32,deflateRawSync}=await import('node:zlib');
  const {root,policy,configure,publish}=await fixture(t);
  const file=join(root,'assets.zip');
  const local=[],central=[];
  let offset=0;
  for(const [name,text] of [['ok.txt','retained'],['no.txt','withheld']]){
    const bytes=Buffer.from(name),data=Buffer.from(text),packed=deflateRawSync(data);
    const h=Buffer.alloc(30),c=Buffer.alloc(46);
    h.writeUInt32LE(0x04034b50); h.writeUInt16LE(20,4); h.writeUInt16LE(8,8);
    h.writeUInt32LE(crc32(data),14); h.writeUInt32LE(packed.length,18);
    h.writeUInt32LE(data.length,22);h.writeUInt16LE(bytes.length,26);
    c.writeUInt32LE(0x02014b50); h.copy(c,6,4); c.writeUInt32LE(offset,42);
    local.push(h,bytes,packed); central.push(c,bytes); offset+=30+bytes.length+packed.length;
  }
  const end=Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);end.writeUInt16LE(2,8);end.writeUInt16LE(2,10);
  end.writeUInt32LE(Buffer.concat(central).length,12);end.writeUInt32LE(offset,16);
  const archive=Buffer.concat([...local,...central,end]);
  await writeFile(file,archive);
  const select=name=>configure({projections:[{type:'zip',path:'assets.zip',keep:[name]}]});
  await select('ok.txt');
  const {app}=await publish(file,'zip');
  const out=await readFile(join(app,'assets.zip'));
  assert.ok(out.includes('retained')&&!out.includes('no.txt'));
  archive[offset+16]^=1;
  await writeFile(file,archive);
  await assert.rejects(preview({input:file,policy}),/checksum/);
  await select('absent.txt');
  await assert.rejects(preview({input:file,policy}),/Missing/);
});

test('SafeTensors metadata removal preserves tensor bytes and rejects invalid ranges',async t=>{
  const {root,policy,configure,publish}=await fixture(t);
  const file=join(root,'weights.safetensors');
  const data=Buffer.from([0,255,3,4]);
  const make=end=>{
    const json=Buffer.from(JSON.stringify({__metadata__:{owner:'private-trainer'},weights:{dtype:'U8',shape:[4],data_offsets:[0,end]}}));
    const head=Buffer.alloc(8);head.writeBigUInt64LE(BigInt(json.length));
    return Buffer.concat([head,json,data]);
  };
  await configure({stripMetadata:['weights.safetensors']});
  await writeFile(file,make(4));
  const {app}=await publish(file,'model');
  const bytes=await readFile(join(app,'weights.safetensors'));
  assert.equal(bytes.includes('private-trainer'),false);
  assert.deepEqual(bytes.subarray(8+Number(bytes.readBigUInt64LE())),data);
  assert.deepEqual(await readFile(file),make(4));
  await writeFile(file,make(5));
  await assert.rejects(preview({input:file,policy}),/SafeTensors/);
});

test('standalone SQLite projection refuses an adjacent journal',async t=>{
  const {root,policy,configure}=await fixture(t);
  const file=join(root,'stock.db');
  await writeFile(file,'placeholder');
  await writeFile(file+'-journal','pending');
  await configure({projections:[{type:'sqlite',path:'stock.db',tables:[{name:'items',columns:['id']}]}]});
  await assert.rejects(preview({input:file,policy}),/sidecars/);
});
