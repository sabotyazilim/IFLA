import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formats, identify } from 'ifla';
import { createPackage } from '@electron/asar';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('format inventory separates hints, unknown files and binary headers', () => {
  const pe = Buffer.alloc(400);
  pe.write('MZ'); pe.writeUInt32LE(64, 60); pe.write('PE', 64);
  pe.writeUInt16LE(224, 84); pe.writeUInt16LE(0x10b, 88);
  assert.equal(identify('a', pe).format, 'native-pe');
  pe.writeUInt32LE(100, 296); pe.writeUInt32LE(72, 300);
  assert.equal(identify('a.dll', pe).format, 'dotnet-managed');
  const uf2 = Buffer.alloc(512);
  uf2.writeUInt32LE(0x0a324655); uf2.writeUInt32LE(0x9e5d5157, 4); uf2.writeUInt32LE(0x0ab16f30, 508);
  const tensor = Buffer.concat([Buffer.alloc(8), Buffer.from('{"data_offsets":[0,0]}')]);
  tensor.writeBigUInt64LE(BigInt(tensor.length - 8));
  for (const [format, bytes] of Object.entries({
    wasm: '0061736d01000000', 'native-elf': '7f454c46', 'native-macho': 'feedfacf',
    'jvm-class': 'cafebabe00000034', 'il2cpp-metadata': 'af1bb1fa', 'archive-zip': '504b0506',
    'android-apk': Buffer.from('PK\x03\x04AndroidManifest.xml'), 'model-gguf': Buffer.from('GGUF'),
    'apple-plist': Buffer.from('bplist00'), 'pcap-capture': 'd4c3b2a1', 'firmware-uf2': uf2,
    'android-dex': Buffer.from('dex\n035\0'), 'erlang-beam': Buffer.from('FOR1____BEAM'),
    sqlite: Buffer.from('SQLite format 3\0'), 'model-safetensors': tensor,
    'gpu-ptx': Buffer.from('.version 7.0\n.target sm_70'), 'python-source': Buffer.from('#!/usr/bin/python3'),
    'python-pyc': '00000d0a0000000000000000', 'evm-bytecode': Buffer.from('0x6001'),
  })) {
    const result = identify(format === 'python-pyc' ? 'x.pyc' : format === 'evm-bytecode' ? 'a.evm' : 'a', Buffer.from(bytes, 'hex'));
    assert.equal(result.format, format);
    assert.equal(result.evidence, 'header');
  }
  for (const ext of ['ts','js','html','map']) assert.equal(identify('a.' + ext, Buffer.alloc(0)).evidence, 'extension');
  assert.equal(identify('a', Buffer.from('MZ')).format, 'unknown');
});

test('directory, standalone and ASAR inventory agree on mismatched file', async t => {
  const root = await mkdtemp(join(tmpdir(), 'ifla-formats-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const app = join(root, 'app');
  await mkdir(app);
  const file = join(app, 'fake.js');
  await writeFile(file, Buffer.from('0061736d01000000', 'hex'));
  const archive = join(root, 'a.asar');
  await createPackage(app, archive);
  const standalone = await formats(file);
  assert.ok(standalone[0].mismatch);
  assert.deepEqual(await formats(app), standalone);
  const [container, ...entries] = await formats(archive);
  assert.equal(container.evidence, 'structure');
  assert.deepEqual(entries, standalone);
});

test('format checks reject malformed binary structures and unsafe ZIP paths without extraction', async () => {
  const { checkFormat } = await import('../dist/structure.js');
  for (const ext of ['wasm','sqlite','gguf','safetensors','exe','so','dylib','class','pyc','uf2','dex','pcap','plist','zip','apk','beam','evm','ptx']) {
    assert.ok(checkFormat('broken.' + ext, Buffer.alloc(12)).includes('invalid-structure'), ext);
  }
  const sqlite = Buffer.alloc(512);
  sqlite.write('SQLite format 3\0');
  sqlite.writeUInt16BE(512, 16);
  sqlite.set([1,1,0,64,32,32], 18);
  assert.deepEqual(checkFormat('x.sqlite', sqlite), []);
  sqlite.writeUInt16BE(513, 16);
  assert.deepEqual(checkFormat('x.sqlite', sqlite), ['invalid-structure']);
  const safe = Buffer.from('{"x":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}');
  const tensor = Buffer.concat([Buffer.alloc(8), safe, Buffer.alloc(4)]);
  tensor.writeBigUInt64LE(BigInt(safe.length));
  assert.deepEqual(checkFormat('x.safetensors', tensor), []);
  assert.deepEqual(checkFormat('x.safetensors', tensor.subarray(0,-1)), ['invalid-structure']);
  const zip = Buffer.alloc(106);
  zip.writeUInt32LE(0x04034b50);
  zip.writeUInt16LE(4,26); zip.write('file',30);
  zip.writeUInt32LE(0x02014b50,34); zip.writeUInt16LE(4,62); zip.write('file',80);
  zip.writeUInt32LE(0x06054b50,84);
  zip.writeUInt16LE(1,92); zip.writeUInt16LE(1,94); zip.writeUInt32LE(50,96); zip.writeUInt32LE(34,100);
  assert.deepEqual(checkFormat('x.zip', zip), []);
  zip.write('../x',80);
  assert.deepEqual(checkFormat('x.zip', zip), ['unsafe-archive']);
});

test('format violations reach standalone inspection, ASAR and policy gate', async t => {
  const { inspectRelease, preview } = await import('ifla');
  const { cp } = await import('node:fs/promises');
  const root = await mkdtemp(join(tmpdir(), 'ifla-deep-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const app = join(root, 'app');
  await cp('examples/electron-app', app, { recursive: true });
  const wasm = join(app, 'bad.wasm');
  await writeFile(wasm, Buffer.from('0061736d0100000001ff','hex'));
  assert.equal((await inspectRelease(wasm)).findings[0].kind, 'invalid-structure');
  await writeFile(join(app, 'other.html'), '<script src="https://example.invalid/a.js"></script>');
  const archive = join(root, 'app.asar');
  await createPackage(app, archive);
  for (const input of [app, archive]) {
    const report = await preview({ input, policy: 'examples/profiles.json' });
    assert.deepEqual(report.blocked.map(x => x.reason).sort(), ['invalid-structure','remote-script']);
  }
});
