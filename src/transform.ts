import { checkFormat } from './structure.js';
import { comments } from './comments.js';

const decode = (b: Buffer) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);

function cleanMap(value: unknown, depth = 0) {
  if (depth > 32 || !value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid source map');
  const map = value as Record<string, unknown>;
  if (map.version !== 3) throw new Error('Expected source map v3');
  delete map.sourcesContent;
  if (Array.isArray(map.sections)) {
    for (const section of map.sections) cleanMap(section?.map, depth + 1);
  } else if (!Array.isArray(map.sources) || typeof map.mappings !== 'string') throw new Error('Incomplete source map');
}

function wasmMetadata(bytes: Buffer) {
  if (!WebAssembly.validate(new Uint8Array(bytes))) throw new Error('Invalid WebAssembly module');
  const parts = [bytes.subarray(0,8)];
  let pos = 8;
  function u32(end: number) {
    let value = 0;
    for (let n = 0; n < 5 && pos < end; n++) {
      const next = bytes[pos++];
      if (n === 4 && next > 15) break;
      value += (next & 127) * 2 ** (7*n);
      if (!(next & 128)) return value;
    }
    throw new Error('Invalid section length');
  }
  while (pos < bytes.length) {
    const start = pos;
    const id = bytes[pos++];
    const length = u32(bytes.length);
    const end = pos + length;
    if (end > bytes.length) throw new Error('Truncated WASM section');
    let remove = false;
    if (id === 0) {
      const size = u32(end);
      if (pos + size > end) throw new Error('Invalid WASM custom section');
      const name = decode(bytes.subarray(pos, pos + size));
      remove = ['sourceMappingURL','external_debug_info'].includes(name) || /^\.debug_/.test(name);
    }
    if (!remove) parts.push(bytes.subarray(start,end));
    pos = end;
  }
  const out = Buffer.concat(parts);
  if (!WebAssembly.validate(out)) throw new Error('Invalid transformed WebAssembly module');
  return out;
}

export function stripMetadata(path: string, bytes: Buffer): Buffer {
  if (/\.safetensors$/i.test(path)) {
    if (checkFormat(path,bytes).length) throw new Error('Invalid SafeTensors input');
    const end=8+Number(bytes.readBigUInt64LE());
    const header=JSON.parse(decode(bytes.subarray(8,end)));
    if (!Object.hasOwn(header,'__metadata__')) return bytes;
    delete header.__metadata__;
    const json=Buffer.from(JSON.stringify(header));
    const size=Math.ceil(json.length/8)*8;
    const out=Buffer.alloc(8+size,32);
    out.writeBigUInt64LE(BigInt(size));
    json.copy(out,8);
    const result=Buffer.concat([out,bytes.subarray(end)]);
    if (checkFormat(path,result).length) throw new Error('Invalid SafeTensors output');
    return result;
  }
  if (/\.wasm$/i.test(path)) return wasmMetadata(bytes);
  if (/\.map$/i.test(path)) {
    let map: unknown;
    try { map = JSON.parse(decode(bytes)); } catch { throw new Error('Invalid source map JSON'); }
    cleanMap(map);
    return Buffer.from(JSON.stringify(map) + '\n');
  }
  if (/\.[cm]?js$/i.test(path)) {
    const source = decode(bytes);
    const parts: string[] = [];
    let cursor = 0;
    for (const c of comments(source)) {
      if (!/^\s*[#@]\s*sourceMappingURL\s*=\s*\S+\s*$/.test(c.value) || source.startsWith('#!',c.start)) continue;
      parts.push(source.slice(cursor,c.start),source.slice(c.start,c.end).replace(/[^\r\n\u2028\u2029]/g,' '));
      cursor = c.end;
    }
    if (!cursor) return bytes;
    const out = parts.join('') + source.slice(cursor);
    comments(out);
    return Buffer.from(out);
  }
  throw new Error('Unsupported metadata transformation');
}
