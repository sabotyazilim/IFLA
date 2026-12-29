import {execFileSync} from 'node:child_process';
import {mkdtemp,copyFile,rm,readFile,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';

const root=await mkdtemp(join(tmpdir(),'ifla-smoke-'));
const npm=(args,cwd)=>execFileSync(process.execPath,[process.env.npm_execpath,...args],{cwd,encoding:'utf8'});
try {
  const [artifact]=JSON.parse(npm(['pack','--ignore-scripts','--json','--pack-destination',root],process.cwd()));
  for(const file of ['package.json','package-lock.json']) await copyFile(file,join(root,file));
  npm(['ci','--omit=dev','--ignore-scripts','--no-fund','--no-audit','--prefer-offline'],root);
  const manifest=JSON.parse(await readFile(join(root,'package.json'),'utf8'));
  manifest.name='ifla-smoke-consumer';
  delete manifest.exports;
  delete manifest.bin;
  await writeFile(join(root,'package.json'),JSON.stringify(manifest));
  npm(['install','--omit=dev','--ignore-scripts','--no-audit','--no-fund','--prefer-offline','--no-save','./'+artifact.filename],root);
  const cli=join(root,'node_modules','ifla','dist','cli.js');
  const plan=JSON.parse(execFileSync(process.execPath,[cli,'preview',resolve('examples/electron-app'),'--policy',resolve('examples/profiles.json')],{cwd:root,encoding:'utf8'}));
  assert.deepEqual(plan.blocked,[]);
  assert.deepEqual(plan.remove,['build-notes.txt']);
  execFileSync(process.execPath,['--input-type=module','-e',
    "import 'ifla'; import 'ifla/security'; import 'ifla/updates'; import 'ifla/mcp'; import 'ifla/plugins'; import 'ifla/os-key'"],{cwd:root});
  execFileSync(process.execPath,['--input-type=module','-e',`
    import {Client} from '@modelcontextprotocol/sdk/client/index.js';
    import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
    import {agentConfig} from 'ifla/mcp';
    import assert from 'node:assert/strict';
    const server=JSON.parse(agentConfig('vscode',{input:process.argv[1],policy:process.argv[2]})).servers.ifla;
    const client=new Client({name:'installed-test',version:'1'});
    try {
      await client.connect(new StdioClientTransport(server));
      const {prompts}=await client.listPrompts();
      assert.equal(prompts.length,7);
      for(const {name} of prompts) assert.equal((await client.getPrompt({name})).messages.length,1);
      assert.ok(!(await client.callTool({name:'ifla_preview',arguments:{}})).isError);
    } finally {await client.close()}
  `,resolve('examples/electron-app'),resolve('examples/profiles.json')],{cwd:root,timeout:30000});
  console.log('Clean production install and tarball preview passed');
} finally {
  await rm(root,{recursive:true,force:true,maxRetries:4});
}
