import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { agentConfig } from 'ifla/mcp';

const options = { input: 'examples/electron-app', policy: 'examples/profiles.json' };

test('MCP stdio client uses fixed targets, validates arguments and pages results', async t => {
  const { command, args } = JSON.parse(agentConfig('vscode', options)).servers.ifla;
  const client = new Client({ name: 'ifla-test', version: '1' });
  t.after(() => client.close());
  await client.connect(new StdioClientTransport({ command, args }));
  const names = (await client.listTools()).tools.map(tool => tool.name);
  assert.ok(names.includes('ifla_preview') && !names.includes('ifla_verify') && !names.includes('ifla_build'));
  const call = (name, args = {}) => client.callTool({ name, arguments: args });
  const plan = JSON.parse((await call('ifla_preview', { limit: 1 })).content[0].text);
  assert.equal(plan.keep.items.length, 1);
  assert.equal(plan.blocked.total, 0);
  assert.equal((await call('ifla_preview', { input: '../' })).isError, true);
  assert.equal((await call('ifla_lint', { limit: 101 })).isError, true);
  const previous = await call('ifla_run_lookup', { runId: plan.runId });
  assert.deepEqual(JSON.parse(previous.content[0].text), plan);
  for (const name of names.filter(name => name !== 'ifla_run_lookup')) assert.ok(!(await call(name)).isError, name);
});

test('agent templates omit secrets and require matching verification parameters', () => {
  assert.match(agentConfig('codex', options), /mcp_servers.ifla/);
  const server = JSON.parse(agentConfig('claude', options)).mcpServers.ifla;
  assert.equal(server.type, 'stdio');
  assert.ok(!server.env);
  assert.throws(() => agentConfig('vscode', { ...options, output: '.' }));
});

test('per-project agent lifecycle never overwrites existing or edited client settings', async t => {
  const { manageAgent } = await import('../dist/agents.js');
  const { mkdtemp, rm, appendFile, readFile, stat } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const root = await mkdtemp(join(tmpdir(), 'ifla-clients-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await assert.rejects(manageAgent(root, 'vscode', 'install', { ...options, input: root }), /outside/);
  for (const client of ['claude', 'vscode', 'codex']) {
    const first = await manageAgent(root, client, 'install', options);
    await assert.rejects(manageAgent(root, client, 'install', options), /EEXIST/);
    const next = await manageAgent(root, client, 'update', { ...options, policy: 'examples/policy.json' }, first.sha256);
    await assert.rejects(manageAgent(root, client, 'remove', undefined, first.sha256), /changed/);
    await manageAgent(root, client, 'remove', undefined, next.sha256);
    await assert.rejects(stat(first.path), { code: 'ENOENT' });
    await manageAgent(root, client, 'install', options);
    await appendFile(first.path, ' ');
    await assert.rejects(manageAgent(root, client, 'update', options, first.sha256), /changed/);
    assert.ok((await readFile(first.path, 'utf8')).endsWith(' '));
  }
});

test('skill prompts disclose unavailable checks without taking target paths from the client',async t=>{
  const client=new Client({name:'skills-basic',version:'1'});
  t.after(()=>client.close());
  const {command,args}=JSON.parse(agentConfig('claude',options)).mcpServers.ifla;
  await client.connect(new StdioClientTransport({command,args}));
  const prompts=(await client.listPrompts()).prompts;
  assert.equal(prompts.length,7);
  for(const p of prompts) assert.equal(p.arguments?.length??0,0);
  const get=async name=>(await client.getPrompt({name})).messages[0].content.text;
  assert.match(await get('ifla-benchmark'),/--evidence/);
  assert.match(await get('ifla-integrity'),/--output --public-key/);
  assert.match(await get('ifla-recovery'),/--previous/);
  assert.ok((await get('ifla-audit')).startsWith('# '));
  assert.throws(()=>agentConfig('codex',{...options,previous:'old'}),/signed target/);
});

test('evidence and signed comparison settings survive managed agent updates',async t=>{
  const {manageAgent}=await import('../dist/agents.js');
  const {mkdtemp,rm,readFile}=await import('node:fs/promises');
  const {tmpdir}=await import('node:os');
  const {join}=await import('node:path');
  const root=await mkdtemp(join(tmpdir(),'ifla-skills-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  for(const client of ['codex','vscode','claude']){
    const first=await manageAgent(root,client,'install',{...options,evidence:'bench'});
    const full={...options,output:'new',publicKey:'pub',previous:'old',evidence:'bench'};
    const next=await manageAgent(root,client,'update',full,first.sha256);
    assert.equal(await readFile(next.path,'utf8'),agentConfig(client,full)+'\n');
    await manageAgent(root,client,'remove',undefined,next.sha256);
  }
});
