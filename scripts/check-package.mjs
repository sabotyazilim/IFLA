import {execFileSync} from 'node:child_process';
import {readFileSync,readdirSync,lstatSync} from 'node:fs';
import assert from 'node:assert/strict';

const pkg=JSON.parse(readFileSync('package.json','utf8'));
assert.equal(pkg.private,true,'Publishing must remain disabled');
const [pack]=JSON.parse(execFileSync(process.execPath,[process.env.npm_execpath,'pack','--dry-run','--ignore-scripts','--json'],{encoding:'utf8'}));
const expected=['package.json','README.md','LICENSE','THIRD_PARTY_NOTICES.md',
  'desktop/index.html','desktop/main.cjs','desktop/preload.cjs','desktop/ui.js','desktop/style.css'];
for(const id of ['audit','protect','policy','integrity','release','recovery','benchmark']){
  const dir='skills/ifla-'+id;
  for(const file of ['SKILL.md','agents/openai.yaml']){
    const path=dir+'/'+file;
    expected.push(path);
    const local='.agents/'+path;
    assert.ok(lstatSync(local).isFile(),local);
    assert.equal(readFileSync(local,'utf8').replaceAll('\r\n','\n'),
      readFileSync(path,'utf8').replaceAll('\r\n','\n'),'Outdated project skill: '+path);
  }
}
for(const name of readdirSync('src')){
  if(!/^[a-z][a-z0-9-]*\.ts$/.test(name)) throw new Error('Review unexpected source entry: '+name);
  expected.push('dist/'+name.replace(/\.ts$/,'.js'),'dist/'+name.replace(/\.ts$/,'.d.ts'));
}
assert.deepEqual(pack.files.map(f=>f.path).sort(),expected.sort(),'Review unexpected or missing package files');
for(const path of expected){
  assert.ok(lstatSync(path).isFile(),path);
  assert.doesNotMatch(readFileSync(path,'utf8'),/-----BEGIN (?:ENCRYPTED |RSA |OPENSSH |EC )?PRIVATE KEY-----\s+[A-Za-z0-9+/]{32}/,path);
}
for(const path of [...Object.values(pkg.bin),...Object.values(pkg.exports).flatMap(Object.values)])
  assert.ok(expected.includes(path.replace(/^\.\//,'')),path);
console.log('Checked '+expected.length+' files in '+pack.name+'@'+pack.version+' ('+pack.size+' bytes)');
