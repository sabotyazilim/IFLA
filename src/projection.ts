import { z } from 'zod';
import { crc32, inflateRawSync } from 'node:zlib';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { checkFormat } from './structure.js';
import { readRegularFile } from './core-fs.js';

const name = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,62}$/).refine(n=>!/^sqlite_/i.test(n));
const path = z.string().min(1).max(1024);
const spec = z.discriminatedUnion('type',[
  z.strictObject({type:z.literal('zip'),path,keep:z.array(path).min(1).max(1024)}),
  z.strictObject({type:z.literal('sqlite'),path,tables:z.array(z.strictObject({
    name, columns:z.array(name).min(1).max(128)
  })).min(1).max(64)}),
]);
export type Projection = z.infer<typeof spec>;
export function projections(value:unknown):Projection[] {
  const result=z.array(spec).max(32).safeParse(value);
  if (!result.success || new Set(result.data.map(p=>p.path)).size!==result.data.length) throw new Error('Invalid projection list');
  return result.data;
}

const limit=8*1024*1024;
function filterZip(b:Buffer, keep:string[]) {
  if (checkFormat('source.zip',b).length || !b.length || b.includes('AndroidManifest.xml')) throw new Error('Unsupported or invalid ZIP');
  // Only ordinary non-encrypted ZIP archives with no comment. Never extract paths to disk.
  const end = b.length-22;
  if (end<0 || b.readUInt32LE(end)!==0x06054b50 || b.readUInt16LE(end+20)) throw new Error('ZIP comments unsupported');
  const wanted=new Set(keep);
  if (wanted.size!==keep.length) throw new Error('Duplicate ZIP selection');
  let cursor=b.readUInt32LE(end+16), length=0;
  const directory:Buffer[]=[], local:Buffer[]=[];
  for (let i=0;i<b.readUInt16LE(end+10);i++) {
    const pos=cursor;
    const n=b.readUInt16LE(pos+28);
    const bytes=b.subarray(pos+46,pos+46+n);
    const filename=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    if (/^META-INF\/.*\.(SF|RSA|DSA|EC)$/i.test(filename)) throw new Error('Signed ZIP unsupported');
    cursor+=46+n+b.readUInt16LE(pos+30)+b.readUInt16LE(pos+32);
    if (!wanted.delete(filename)) continue;
    if (filename.split('/').some(p=>!p || p==='.' || /[. ]$|[<>"|?*\x00-\x1f]/.test(p) ||
        /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p))) throw new Error('Unsafe ZIP entry');
    const offset=b.readUInt32LE(pos+42), method=b.readUInt16LE(pos+10);
    const packed=b.readUInt32LE(pos+20), size=b.readUInt32LE(pos+24);
    if (size>limit-length || ![0,8].includes(method) || b.readUInt16LE(offset+8)!==method ||
        b.readUInt16LE(offset+6)!==b.readUInt16LE(pos+8) || b.readUInt16LE(pos+8)&~0x80e) throw new Error('Unsupported ZIP entry');
    const start=offset+30+n+b.readUInt16LE(offset+28);
    const raw=b.subarray(start,start+packed);
    const data=method===0 ? raw : inflateRawSync(raw,{maxOutputLength:Math.max(1,size)});
    if (data.length!==size || crc32(data)!==b.readUInt32LE(pos+16)) throw new Error('ZIP checksum mismatch');
    const header=Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50);
    header.writeUInt16LE(20,4);
    header.writeUInt16LE(0x800,6);
    header.writeUInt16LE(33,12);
    header.writeUInt32LE(crc32(data),14);
    header.writeUInt32LE(size,18);
    header.writeUInt32LE(size,22);
    header.writeUInt16LE(n,26);
    const central=Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50);
    central.writeUInt16LE(20,4);
    header.copy(central,6,4);
    central.writeUInt32LE(length,42);
    local.push(header,bytes,data);
    directory.push(central,bytes);
    length+=30+n+size;
  }
  if (cursor!==end || wanted.size) throw new Error('Missing ZIP entry or invalid directory');
  const tail=Buffer.alloc(22);
  tail.writeUInt32LE(0x06054b50);
  tail.writeUInt16LE(keep.length,8);
  tail.writeUInt16LE(keep.length,10);
  tail.writeUInt32LE(directory.reduce((n,part)=>n+part.length,0),12);
  tail.writeUInt32LE(length,16);
  const result=Buffer.concat([...local,...directory,tail]);
  if (result.length>limit || checkFormat('output.zip',result).length) throw new Error('Invalid projected archive');
  return result;
}

async function exportTables(bytes:Buffer, plan:Extract<Projection,{type:'sqlite'}>) {
  const { DatabaseSync } = await import('node:sqlite');
  if (checkFormat('input.sqlite',bytes).length || bytes[18]!==1 || bytes[19]!==1) throw new Error('Expected closed standalone rollback-journal SQLite database');
  const dir=await mkdtemp(join(tmpdir(),'ifla-export-'));
  const source=join(dir,'source.db'), target=join(dir,'result.db');
  try {
    await writeFile(source,bytes,{flag:'wx',mode:0o600});
    const db=new DatabaseSync(source,{readOnly:true,allowExtension:false,enableDoubleQuotedStringLiterals:false});
    try {
      db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON');
      const output=new DatabaseSync(target,{allowExtension:false});
      try {
        output.exec('PRAGMA max_page_count=2048; BEGIN');
        let rows=0;
        for (const t of plan.tables) {
          const entry=db.prepare("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?").get(t.name);
          if (!entry || typeof entry.sql!=='string' || !/^CREATE TABLE\s/i.test(entry.sql)) throw new Error('Ordinary SQLite table required');
          const allowed=new Set(db.prepare('SELECT name FROM pragma_table_xinfo(?) WHERE hidden=0').all(t.name).map(c=>c.name));
          if (t.columns.some(c=>!allowed.has(c))) throw new Error('Unknown or computed column');
          const fields=t.columns.map(c=>'"'+c+'"').join(',');
          const table='"'+t.name+'"';
          output.exec('CREATE TABLE '+table+' ('+fields+')');
          const insert=output.prepare('INSERT INTO '+table+' VALUES ('+t.columns.map(()=>'?').join(',')+')');
          const query=db.prepare('SELECT '+fields+' FROM '+table);
          query.setReadBigInts(true);
          for (const row of query.iterate()) {
            if (++rows>100000) throw new Error('SQLite row limit');
            insert.run(...t.columns.map(c=>row[c]));
          }
        }
        output.exec('COMMIT');
        if (output.prepare('PRAGMA quick_check').get()?.quick_check!=='ok') throw new Error('Invalid SQLite export');
      } finally { output.close(); }
    } finally { db.close(); }
    return readRegularFile(target,limit);
  } finally { await rm(dir,{force:true,recursive:true}); }
}

export async function projectArtifact(plan: Projection, bytes: Buffer) {
  if (plan.type==='zip' && /\.zip$/i.test(plan.path)) return filterZip(bytes,plan.keep);
  if (plan.type==='sqlite' && /\.(?:db|sqlite3?)$/i.test(plan.path)) return exportTables(bytes,plan);
  throw new Error('Projection format mismatch');
}
