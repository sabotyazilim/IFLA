import { lstat } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';
import { scanAsar } from './asar.js';
import { assertSafeDirectory, readPrefix } from './core-fs.js';
import { scanFiles } from './core.js';

const extensions = new Map(Object.entries({
  js: 'javascript', cjs: 'javascript', mjs: 'javascript', jsx: 'javascript',
  ts: 'typescript', tsx: 'typescript', mts: 'typescript', cts: 'typescript',
  asar: 'electron-asar', map: 'sourcemap', html: 'html-bundle', htm: 'html-bundle',
  wasm: 'wasm', py: 'python-source', pyc: 'python-pyc', so: 'native-elf', dylib: 'native-macho',
  exe: 'native-pe', dll: 'native-pe', plist: 'apple-plist', class: 'jvm-class', sqlite: 'sqlite',
  safetensors: 'model-safetensors', gguf: 'model-gguf', dex: 'android-dex', zip: 'archive-zip',
  apk: 'android-apk', beam: 'erlang-beam', evm: 'evm-bytecode', pcap: 'pcap-capture',
  pcapng: 'pcap-capture', ptx: 'gpu-ptx', uf2: 'firmware-uf2',
}));

export const supportedFormats: readonly string[] = Object.freeze([...new Set([
  ...extensions.values(), 'dotnet-managed', 'il2cpp-metadata', 'unknown',
])].sort());

export function extensionHint(path: string) {
  return extensions.get(extname(path).slice(1).toLowerCase());
}

function header(b: Buffer, ext: string, size: number): string | undefined {
  const magic = b.toString('hex', 0, 4);
  const text = b.toString('utf8', 0, 1024);
  if (magic === '0061736d' && b.length >= 8) return 'wasm';
  if (magic === '7f454c46') return 'native-elf';
  if (magic === 'cafebabe' && b.length >= 8 && b.readUInt16BE(6) >= 45) return 'jvm-class';
  if (['feedfacf','feedface','cefaedfe','cffaedfe','cafebabe','bebafeca','cafebabf'].includes(magic)) return 'native-macho';
  if (text.startsWith('MZ') && b.length >= 64) {
    const pe = b.readUInt32LE(60);
    if (pe + 26 <= b.length && b.readUInt32LE(pe) === 0x4550) {
      const optional = pe + 24;
      const kind = b.readUInt16LE(optional);
      const cli = optional + (kind === 0x20b ? 112 : 96) + 14 * 8;
      if ([0x10b, 0x20b].includes(kind) && cli + 8 <= b.length &&
          cli + 8 <= optional + b.readUInt16LE(pe + 20) &&
          b.readUInt32LE(cli) && b.readUInt32LE(cli + 4)) return 'dotnet-managed';
      return 'native-pe';
    }
  }
  if (text.startsWith('SQLite format 3\0')) return 'sqlite';
  if (text.startsWith('GGUF')) return 'model-gguf';
  if (/^dex\n\d{3}\0/.test(text)) return 'android-dex';
  if (magic === 'af1bb1fa') return 'il2cpp-metadata';
  if (text.startsWith('FOR1') && b.toString('latin1', 8, 12) === 'BEAM') return 'erlang-beam';
  if (['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d','0a0d0d0a'].includes(magic)) return 'pcap-capture';
  if (b.length >= 512 && magic === '5546320a' && b.readUInt32LE(4) === 0x9e5d5157 && b.readUInt32LE(508) === 0x0ab16f30) return 'firmware-uf2';
  if (['504b0304','504b0506','504b0708'].includes(magic)) {
    return b.includes('AndroidManifest.xml') ? 'android-apk' : 'archive-zip';
  }
  if (text.startsWith('bplist00') || /<plist[\s>]/.test(text) && ext === 'plist') return 'apple-plist';
  if (ext === 'pyc' && b.length >= 12 && b.readUInt16LE(2) === 0x0a0d) return 'python-pyc';
  if (b.length > 9 && b[8] === 123 && b.readBigUInt64LE() <= BigInt(size - 8) &&
      /"data_offsets"\s*:/.test(b.toString('utf8', 8))) return 'model-safetensors';
  if (/^#![^\n]*\bpython[23]?\b/.test(text)) return 'python-source';
  if (/^\s*\.version\s+\d+\.\d+/m.test(text) && /\.target\s+sm_/.test(text)) return 'gpu-ptx';
  if (ext === 'evm' && /^(?:0x)?(?:[0-9a-f]{2})+\s*$/i.test(text)) return 'evm-bytecode';
}

export function identify(path: string, bytes: Buffer, size = bytes.length) {
  const ext = extname(path).slice(1).toLowerCase();
  const hint = extensions.get(ext);
  const detected = header(bytes, ext, size);
  const format = detected ?? hint ?? 'unknown';
  const compatible = (hint === 'native-pe' && detected === 'dotnet-managed') ||
    (hint === 'android-apk' && detected === 'archive-zip') || (hint === 'archive-zip' && detected === 'android-apk');
  return { path, size, format, evidence: detected ? 'header' : hint ? 'extension' : 'unknown',
    mismatch: !!(hint && detected && hint !== detected && !compatible) };
}

export async function formats(input: string) {
  const stat = await lstat(input);
  if (stat.isDirectory()) {
    const root = assertSafeDirectory(input);
    const { files } = await scanFiles(root);
    return files.map(f => identify(f.path, readPrefix(join(root, f.path), 65536), f.size));
  }
  if (/\.asar$/i.test(input)) {
    const archive = await scanAsar(input);
    return [{ path: basename(input), format: 'electron-asar', evidence: 'structure', mismatch: false, size: archive.archiveSize },
      ...archive.files.map(f => identify(f.path, archive.readPrefix(f.path, 65536), f.size))];
  }
  return [identify(basename(input), readPrefix(input, 65536), stat.size)];
}
