import { identify } from './formats.js';

export type FormatIssue = 'format-mismatch' | 'invalid-structure' | 'unsafe-archive' | 'format-limit' | 'remote-script' | 'debug-metadata';

function zip(b: Buffer, apk: boolean): FormatIssue | undefined {
  // Central directory only. Do not decompress or write archive members.
  let end = b.length - 22;
  const min = Math.max(0, end - 65535);
  while (end >= min && (b.readUInt32LE(end) !== 0x06054b50 || end + 22 + b.readUInt16LE(end + 20) !== b.length)) end--;
  if (end < min) return 'invalid-structure';
  
  const count = b.readUInt16LE(end + 10);
  let pos = b.readUInt32LE(end + 16);
  if (count === 65535 || b.readUInt32LE(end + 4)) return 'format-limit';
  if (count !== b.readUInt16LE(end + 8) || pos + b.readUInt32LE(end + 12) !== end) return 'invalid-structure';
  const names = new Set<string>();
  let total = 0;
  for (let i = 0; i < count; i++) {
    if (pos + 46 > end || b.readUInt32LE(pos) !== 0x02014b50) return 'invalid-structure';
    const n = b.readUInt16LE(pos + 28);
    const offset = b.readUInt32LE(pos + 42);
    const name = b.subarray(pos + 46, pos + 46 + n);
    const text = name.toString('utf8').normalize('NFC').toLowerCase();
    if (text.includes('\ufffd') || (b.readUInt16LE(pos + 8) & 1)) return 'format-limit';
    total += b.readUInt32LE(pos + 24);
    if (!n || /[\\:\0]/.test(text) || text.startsWith('/') || text.split('/').includes('..') ||
        names.has(text) || (b.readUInt16LE(pos + 40) & 0xf000) === 0xa000 || total > 1024 ** 3) return 'unsafe-archive';
    if (offset + 30 > b.readUInt32LE(end + 16) || b.readUInt32LE(offset) !== 0x04034b50 ||
        b.readUInt16LE(offset + 26) !== n || !b.subarray(offset + 30, offset + 30 + n).equals(name) ||
        offset + 30 + n + b.readUInt16LE(offset + 28) + b.readUInt32LE(pos + 20) > b.readUInt32LE(end + 16)) return 'invalid-structure';
    names.add(text);
    pos += 46 + n + b.readUInt16LE(pos + 30) + b.readUInt16LE(pos + 32);
  }
  if (pos !== end || (apk && !names.has('androidmanifest.xml'))) return 'invalid-structure';
}

function tensors(b: Buffer) {
  const length = Number(b.readBigUInt64LE());
  if (length < 2 || length > b.length - 8 || b[8] !== 123) return false;
  const data = JSON.parse(b.toString('utf8', 8, 8 + length));
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const ranges: number[][] = [];
  for (const [name, t] of Object.entries<any>(data)) {
    if (name === '__metadata__') continue;
    if (!Array.isArray(t.shape) || !t.shape.every((n: number) => Number.isSafeInteger(n) && n >= 0) ||
        typeof t.dtype !== 'string' || !Array.isArray(t.data_offsets) || t.data_offsets.length !== 2 ||
        !t.data_offsets.every(Number.isSafeInteger)) return false;
    const [start, end] = t.data_offsets;
    const bits = /^(?:[UIF]|BF)(8|16|32|64)$/.exec(t.dtype);
    if (bits && end - start !== t.shape.reduce((a: number, n: number) => a * n, 1) * Number(bits[1]) / 8) return false;
    ranges.push([start, end]);
  }
  let cursor = 0;
  for (const [start, end] of ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    if (start !== cursor || end < start) return false;
    cursor = end;
  }
  return cursor === b.length - length - 8;
}

function structural(format: string, b: Buffer): boolean {
  const n = b.length;
  switch (format) {
    case 'wasm': return WebAssembly.validate(new Uint8Array(b));
    case 'sqlite': {
      const page = b.readUInt16BE(16) === 1 ? 65536 : b.readUInt16BE(16);
      return page >= 512 && !(page & (page - 1)) && n % page === 0 && [1, 2].includes(b[18]) &&
        [1, 2].includes(b[19]) && b.readUIntBE(21, 3) === 0x402020;
    }
    case 'model-safetensors': return tensors(b);
    case 'model-gguf': return n >= 24 && [2, 3].includes(b.readUInt32LE(4)) &&
      b.readBigUInt64LE(8) * 24n + b.readBigUInt64LE(16) * 12n <= BigInt(n - 24);
    case 'native-elf': {
      if (![1, 2].includes(b[4]) || ![1, 2].includes(b[5]) || b[6] !== 1) return false;
      const wide = b[4] === 2;
      const u16 = (i: number) => b[5] === 1 ? b.readUInt16LE(i) : b.readUInt16BE(i);
      const offset = (i: number) => wide ? Number(b[5] === 1 ? b.readBigUInt64LE(i) : b.readBigUInt64BE(i))
        : b[5] === 1 ? b.readUInt32LE(i) : b.readUInt32BE(i);
      const p = wide ? 52 : 40;
      return u16(p) === p + 12 && offset(wide ? 32 : 28) + u16(p + 2) * u16(p + 4) <= n &&
        offset(wide ? 40 : 32) + u16(p + 6) * u16(p + 8) <= n;
    }
    case 'native-pe': case 'dotnet-managed': {
      const pe = b.readUInt32LE(60);
      const sections = b.readUInt16LE(pe + 6);
      const start = pe + 24 + b.readUInt16LE(pe + 20);
      if (!sections || start + sections * 40 > n) return false;
      for (let p = start; p < start + sections * 40; p += 40) if (b.readUInt32LE(p + 20) + b.readUInt32LE(p + 16) > n) return false;
      return true;
    }
    case 'native-macho': {
      const magic = b.readUInt32BE();
      const le = [0xcefaedfe, 0xcffaedfe, 0xbebafeca].includes(magic);
      const word = (p: number) => le ? b.readUInt32LE(p) : b.readUInt32BE(p);
      if ([0xcafebabe, 0xbebafeca, 0xcafebabf].includes(magic)) return 8 + word(4) * (magic === 0xcafebabf ? 32 : 20) <= n;
      return ([0xfeedfacf, 0xcffaedfe].includes(magic) ? 32 : 28) + word(20) <= n && word(16) * 8 <= word(20);
    }
    case 'android-dex': return n >= 112 && b.readUInt32LE(32) === n && [112, 120].includes(b.readUInt32LE(36)) && b.readUInt32LE(40) === 0x12345678;
    case 'python-pyc': return n >= 16 && b.readUInt32LE(4) <= 3;
    case 'jvm-class': return n >= 24 && b.readUInt16BE(8) > 0 && b.readUInt16BE(8) <= n;
    case 'il2cpp-metadata': return n >= 16 && b.readUInt32LE(4) > 0 && b.readUInt32LE(8) + b.readUInt32LE(12) <= n;
    case 'erlang-beam': return n >= 12 && b.readUInt32BE(4) + 8 === n;
    case 'pcap-capture': {
      if (b.readUInt32BE() === 0x0a0d0d0a) {
        const le = b.readUInt32LE(8) === 0x1a2b3c4d;
        const length = le ? b.readUInt32LE(4) : b.readUInt32BE(4);
        return length >= 28 && length <= n && b.readUInt32BE(4) === b.readUInt32BE(length - 4);
      }
      return n >= 24 && (b[0] === 0xa1 ? b.readUInt16BE(4) : b.readUInt16LE(4)) === 2;
    }
    case 'firmware-uf2':
      if (n % 512) return false;
      for (let i = 0; i < n; i += 512) {
        if (b.readUInt32LE(i) !== 0x0a324655 || b.readUInt32LE(i + 4) !== 0x9e5d5157 ||
            b.readUInt32LE(i + 16) > 476 || b.readUInt32LE(i + 508) !== 0x0ab16f30) return false;
      }
      return true;
    case 'apple-plist': return b.toString('ascii', 0, 8) === 'bplist00'
      ? n >= 40 && b.readBigUInt64BE(n - 8) < BigInt(n - 32) : b.includes('</plist>');
    case 'evm-bytecode': {
      const hex = b.toString('utf8').trim().replace(/^0x/i, '');
      return hex.length % 2 === 0 && /^[0-9a-f]+$/i.test(hex);
    }
    case 'gpu-ptx': return b.includes('.version') && b.includes('.target') && b.includes('.address_size');
    case 'electron-asar': return b.readUInt32LE() === 4 && b.readUInt32LE(4) + 8 <= n;
    default: return true;
  }
}

export function checkFormat(path: string, b: Buffer): FormatIssue[] {
  const { format, mismatch, evidence } = identify(path, b);
  const issues: FormatIssue[] = mismatch ? ['format-mismatch'] : [];
  try {
    if (['javascript', 'typescript', 'python-source', 'html-bundle'].includes(format)) {
      const source = b.toString('utf8');
      if (format === 'html-bundle' && /<script\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?\/\//i.test(source)) issues.push('remote-script');
      if (/(?:^|\n)\s*(?:debugger\s*;|breakpoint\s*\(\s*\))/.test(source)) issues.push('debug-metadata');
    } else if (format === 'model-safetensors' && b.length >= 8 && b.readBigUInt64LE() > 1048576n && b.readBigUInt64LE() <= BigInt(b.length - 8)) {
      issues.push('format-limit');
    } else if (format === 'archive-zip' || format === 'android-apk') {
      const issue = zip(b, /\.apk$/i.test(path));
      if (issue) issues.push(issue);
    } else if (format !== 'unknown' && format !== 'sourcemap') {
      if ((evidence === 'extension' && !['electron-asar', 'evm-bytecode', 'gpu-ptx', 'model-safetensors'].includes(format)) ||
          !structural(format, b)) issues.push('invalid-structure');
      else if (['wasm', 'native-pe', 'dotnet-managed', 'native-elf', 'jvm-class'].includes(format) &&
        ['.debug_info', 'RSDS', 'SourceDebugExtension', 'sourceMappingURL'].some(marker => b.includes(marker))) issues.push('debug-metadata');
    }
  } catch { issues.push('invalid-structure'); }
  return issues;
}
