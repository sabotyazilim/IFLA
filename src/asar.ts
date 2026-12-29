import { createHash } from "node:crypto";
import { constants, createReadStream, lstatSync, openSync, closeSync, fstatSync, readSync, realpathSync, readdirSync, mkdirSync, copyFileSync, writeFileSync, renameSync, unlinkSync, type Stats } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { Readable } from "node:stream";
import { createPackageFromStreams, type AsarStreamType } from "@electron/asar";
import { assertSafeDirectory, hashRegularFile, readRegularFile, readPrefix } from "./core-fs.js";

const MAX_HEADER = 32 * 1024 * 1024;
const MAX_ENTRIES = 100_000;
const MAX_DEPTH = 128;

export interface AsarFile {
  path: string;
  size: number;
  sha256: string;
  unpacked: boolean;
  executable: boolean;
}

export interface AsarSnapshot {
  archivePath: string;
  archiveSize: number;
  archiveSha256: string;
  directories: string[];
  unpackedDirectories: string[];
  sidecarExists: boolean;
  files: AsarFile[];
  readPrefix(path: string, length: number): Buffer;
  readEntry(path: string, limit: number): Promise<Buffer>;
}

interface Entry extends AsarFile { offset?: number; integrity?: Integrity }
interface Integrity { algorithm: "SHA256"; hash: string; blockSize: number; blocks: string[] }
interface Internal { entries: Entry[]; dataStart: number; unpackedDirs: Set<string> }
const internal = new WeakMap<AsarSnapshot, Internal>();

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Reject ambiguous duplicate members before JSON.parse discards them.
function parseHeader(text: string): unknown {
  let i = 0;
  const whitespace = () => { while (/\s/u.test(text[i] ?? "") && i < text.length) i++; };
  const string = (): string => {
    const start = i++;
    while (i < text.length) {
      if (text[i] === "\\") { i += 2; continue; }
      if (text[i++] === '"') return JSON.parse(text.slice(start, i)) as string;
    }
    throw new Error("Invalid ASAR JSON string");
  };
  const value = (depth: number): void => {
    if (depth > MAX_DEPTH * 3) throw new Error("ASAR JSON nesting exceeds limit");
    whitespace();
    if (text[i] === '"') { string(); return; }
    if (text[i] === "{") {
      i++; whitespace(); const keys = new Set<string>();
      if (text[i] === "}") { i++; return; }
      while (true) {
        whitespace(); if (text[i] !== '"') throw new Error("Invalid ASAR JSON object");
        const key = string(); if (keys.has(key)) throw new Error("Duplicate ASAR JSON key"); keys.add(key);
        whitespace(); if (text[i++] !== ":") throw new Error("Invalid ASAR JSON object");
        value(depth + 1); whitespace();
        const next = text[i++]; if (next === "}") return; if (next !== ",") throw new Error("Invalid ASAR JSON object");
      }
    }
    if (text[i] === "[") {
      i++; whitespace(); if (text[i] === "]") { i++; return; }
      while (true) { value(depth + 1); whitespace(); const next = text[i++]; if (next === "]") return; if (next !== ",") throw new Error("Invalid ASAR JSON array"); }
    }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/u.exec(text.slice(i));
    if (!match) throw new Error("Invalid ASAR JSON value");
    i += match[0].length;
  };
  value(0); whitespace(); if (i !== text.length) throw new Error("Trailing ASAR JSON data");
  return JSON.parse(text) as unknown;
}

function safeName(name: string): void {
  if (!name || name === "." || name === ".." || name !== name.normalize("NFC") || /[<>:"/\\|?*\x00-\x1f]/u.test(name) || /[. ]$/u.test(name) || /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .]|$)/iu.test(name)) {
    throw new Error(`Unsafe ASAR entry name: ${name}`);
  }
}

function keysOnly(object: Record<string, unknown>, allowed: string[]): void {
  if (Object.keys(object).some(key => !allowed.includes(key))) throw new Error("Unsupported ASAR header field");
}

function readExact(fd: number, offset: number, length: number): Buffer {
  const result = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const count = readSync(fd, result, done, length - done, offset + done);
    if (!count) throw new Error("Truncated ASAR archive");
    done += count;
  }
  return result;
}

function sameFile(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

function openArchive(path: string): { fd: number; stat: Stats } {
  assertSafeDirectory(dirname(path));
  const before = lstatSync(path);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error("ASAR input must be a regular file");
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || !sameFile(before, stat)) throw new Error("ASAR changed while opening");
    return { fd, stat };
  } catch (error) { closeSync(fd); throw error; }
}

function checkArchive(path: string, fd: number, stat: Stats): void {
  const now = lstatSync(path);
  if (!now.isFile() || now.isSymbolicLink() || !sameFile(stat, now) || !sameFile(stat, fstatSync(fd))) throw new Error("ASAR changed while reading");
}

function parseIntegrity(value: unknown, size: number): Integrity | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value)) throw new Error("Invalid ASAR integrity");
  keysOnly(value, ["algorithm", "hash", "blockSize", "blocks"]);
  const { algorithm, hash, blockSize, blocks } = value;
  if (algorithm !== "SHA256" || typeof hash !== "string" || !/^[a-f0-9]{64}$/u.test(hash) || typeof blockSize !== "number" || !Number.isSafeInteger(blockSize) || blockSize <= 0 || blockSize > 64 * 1024 * 1024 || !Array.isArray(blocks) || blocks.length !== Math.max(1, Math.ceil(size / blockSize)) || !blocks.every(item => typeof item === "string" && /^[a-f0-9]{64}$/u.test(item))) throw new Error("Invalid ASAR integrity");
  return { algorithm, hash, blockSize, blocks } as Integrity;
}

function streamEntry(snapshot: AsarSnapshot, entry: Entry, dataStart: number): Readable {
  if (entry.unpacked) return createReadStream(join(`${snapshot.archivePath}.unpacked`, ...entry.path.split("/")));
  if (entry.size === 0) return Readable.from([]);
  return createReadStream(snapshot.archivePath, { start: dataStart + entry.offset!, end: dataStart + entry.offset! + entry.size - 1 });
}

async function hashEntry(snapshot: AsarSnapshot, entry: Entry, dataStart: number): Promise<string> {
  const full = createHash("sha256");
  let block = createHash("sha256"); let blockBytes = 0; let size = 0; const blocks: string[] = [];
  for await (const chunk of streamEntry(snapshot, entry, dataStart)) {
    const bytes = chunk as Buffer; size += bytes.length; full.update(bytes);
    if (entry.integrity) {
      let i = 0;
      while (i < bytes.length) {
        const count = Math.min(bytes.length - i, entry.integrity.blockSize - blockBytes);
        block.update(bytes.subarray(i, i + count)); blockBytes += count; i += count;
        if (blockBytes === entry.integrity.blockSize) { blocks.push(block.digest("hex")); block = createHash("sha256"); blockBytes = 0; }
      }
    }
  }
  if (size !== entry.size) throw new Error(`ASAR entry size mismatch: ${entry.path}`);
  const digest = full.digest("hex");
  if (entry.integrity) {
    if (blockBytes > 0 || size === 0) blocks.push(block.digest("hex"));
    if (digest !== entry.integrity.hash || JSON.stringify(blocks) !== JSON.stringify(entry.integrity.blocks)) throw new Error(`ASAR integrity mismatch: ${entry.path}`);
  }
  return digest;
}

export async function scanAsar(input: string): Promise<AsarSnapshot> {
  const requested = resolve(input);
  assertSafeDirectory(dirname(requested));
  const initial = lstatSync(requested);
  if (!initial.isFile() || initial.isSymbolicLink()) throw new Error("ASAR input must be a regular file");
  const archivePath = realpathSync.native(requested);
  const physical = await hashRegularFile(archivePath);
  const { fd, stat } = openArchive(archivePath);
  let root: unknown; let dataStart: number;
  try {
    const first = readExact(fd, 0, 16);
    const headerSize = first.readUInt32LE(4); const jsonLength = first.readUInt32LE(12);
    if (first.readUInt32LE(0) !== 4 || headerSize < 8 || headerSize > MAX_HEADER || headerSize % 4 !== 0 || first.readUInt32LE(8) !== headerSize - 4 || jsonLength > headerSize - 8 || 8 + headerSize > stat.size || headerSize !== 8 + Math.ceil(jsonLength / 4) * 4) throw new Error("Invalid ASAR pickle header");
    const payload = readExact(fd, 16, headerSize - 8);
    if (payload.subarray(jsonLength).some(byte => byte !== 0)) throw new Error("Invalid ASAR header padding");
    const json = new TextDecoder("utf-8", { fatal: true }).decode(payload.subarray(0, jsonLength));
    root = parseHeader(json); dataStart = 8 + headerSize;
    checkArchive(archivePath, fd, stat);
  } finally { closeSync(fd); }

  const entries: Entry[] = []; const directories: string[] = []; const unpackedDirs = new Set<string>(); const seen = new Set<string>();
  const walk = (node: unknown, parent: string, depth: number): void => {
    if (depth > MAX_DEPTH || !isRecord(node)) throw new Error("Invalid ASAR directory");
    keysOnly(node, ["files", "unpacked"]);
    if (!isRecord(node.files) || (node.unpacked !== undefined && typeof node.unpacked !== "boolean")) throw new Error("Invalid ASAR directory");
    if (parent && node.unpacked === true) unpackedDirs.add(parent);
    for (const [name, value] of Object.entries(node.files)) {
      safeName(name); const path = parent ? `${parent}/${name}` : name;
      const folded = path.toLowerCase(); if (seen.has(folded)) throw new Error(`Colliding ASAR path: ${path}`); seen.add(folded);
      if (seen.size > MAX_ENTRIES) throw new Error("ASAR entry limit exceeded");
      if (!isRecord(value)) throw new Error(`Invalid ASAR entry: ${path}`);
      if ("files" in value) { directories.push(path); walk(value, path, depth + 1); continue; }
      keysOnly(value, ["size", "offset", "unpacked", "executable", "integrity"]);
      const size = value.size;
      if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0 || size > 0xffffffff || (value.unpacked !== undefined && typeof value.unpacked !== "boolean") || (value.executable !== undefined && typeof value.executable !== "boolean")) throw new Error(`Invalid ASAR entry: ${path}`);
      const unpacked = value.unpacked === true;
      let offset: number | undefined;
      if (unpacked) { if (value.offset !== undefined) throw new Error("Invalid unpacked ASAR offset"); }
      else {
        if (typeof value.offset !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(value.offset)) throw new Error("Invalid ASAR offset");
        offset = Number(value.offset); if (!Number.isSafeInteger(offset) || offset + size > physical.size - dataStart) throw new Error("ASAR offset outside archive");
      }
      entries.push({ path, size, sha256: "", unpacked, executable: value.executable === true, offset, integrity: parseIntegrity(value.integrity, size) });
    }
  };
  walk(root, "", 0);
  const ranges = entries.filter(entry => !entry.unpacked && entry.size > 0).map(entry => ({ start: entry.offset!, end: entry.offset! + entry.size })).sort((a, b) => a.start - b.start || a.end - b.end);
  let end = 0; let previous: {start:number;end:number} | undefined;
  for (const range of ranges) {
    if (previous && range.start === previous.start && range.end === previous.end) continue;
    if (range.start !== end) throw new Error("ASAR contains overlapping or unindexed data");
    end = range.end; previous = range;
  }
  if (end !== physical.size - dataStart) throw new Error("ASAR contains trailing or unindexed data");

  const sidecar = `${archivePath}.unpacked`; let sidecarExists = false; const unpackedDirectories: string[] = []; const sidecarFiles = new Set<string>();
  try { lstatSync(sidecar); sidecarExists = true; } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  if (sidecarExists) {
    assertSafeDirectory(sidecar);
    const visit = (dir: string, prefix: string, depth: number): void => {
      if (depth > MAX_DEPTH) throw new Error("ASAR sidecar depth exceeded");
      for (const item of readdirSync(dir, { withFileTypes: true })) {
        safeName(item.name); const path = prefix ? `${prefix}/${item.name}` : item.name; const full = join(dir, item.name); const info = lstatSync(full);
        if (info.isSymbolicLink()) throw new Error(`ASAR sidecar contains a link: ${path}`);
        if (info.isDirectory()) { unpackedDirectories.push(path); visit(full, path, depth + 1); }
        else if (info.isFile()) sidecarFiles.add(path);
        else throw new Error(`Unsupported ASAR sidecar entry: ${path}`);
        if (sidecarFiles.size + unpackedDirectories.length > MAX_ENTRIES) throw new Error("ASAR sidecar entry limit exceeded");
      }
    };
    visit(sidecar, "", 0);
  }
  const unpackedFiles = entries.filter(entry => entry.unpacked);
  if (sidecarFiles.size !== unpackedFiles.length || unpackedFiles.some(entry => !sidecarFiles.has(entry.path))) throw new Error("ASAR sidecar files do not match archive");
  directories.sort(); unpackedDirectories.sort(); entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const byPath = new Map(entries.map(entry => [entry.path, entry]));
  const snapshot: AsarSnapshot = { readPrefix(path, length) {
    const entry = byPath.get(path);
    if (!entry || !Number.isSafeInteger(length) || length < 0 || length > 65536) throw new Error('Invalid header request');
    if (entry.unpacked) return readPrefix(join(sidecar, ...entry.path.split('/')), length);
    const opened = openArchive(archivePath);
    try {
      const bytes = readExact(opened.fd, dataStart + entry.offset!, Math.min(length, entry.size));
      checkArchive(archivePath, opened.fd, opened.stat);
      return bytes;
    } finally { closeSync(opened.fd); }
  }, archivePath, archiveSize: physical.size, archiveSha256: physical.sha256, directories, unpackedDirectories, sidecarExists, files: [], async readEntry(path, limit) {
    if (!Number.isSafeInteger(limit) || limit < 0) throw new Error("Invalid ASAR entry size limit");
    const entry = byPath.get(path); if (!entry || entry.size > limit) throw new Error(`ASAR entry unavailable or too large: ${path}`);
    if (entry.unpacked) {
      const bytes = readRegularFile(join(sidecar, ...entry.path.split("/")), limit);
      if (bytes.length !== entry.size || createHash("sha256").update(bytes).digest("hex") !== entry.sha256) throw new Error("ASAR entry changed");
      return bytes;
    }
    const opened = openArchive(archivePath);
    try { const bytes = readExact(opened.fd, dataStart + entry.offset!, entry.size); checkArchive(archivePath, opened.fd, opened.stat); if (createHash("sha256").update(bytes).digest("hex") !== entry.sha256) throw new Error("ASAR entry changed"); return bytes; } finally { closeSync(opened.fd); }
  } };
  for (const entry of entries) {
    if (entry.unpacked) {
      const result = await hashRegularFile(join(sidecar, ...entry.path.split("/")));
      if (result.size !== entry.size) throw new Error(`ASAR entry size mismatch: ${entry.path}`);
      entry.sha256 = result.sha256;
    } else entry.sha256 = await hashEntry(snapshot, entry, dataStart);
    if (entry.unpacked && entry.integrity && await hashEntry(snapshot, entry, dataStart) !== entry.sha256) throw new Error(`ASAR entry changed during scan: ${entry.path}`);
    snapshot.files.push({ path: entry.path, size: entry.size, sha256: entry.sha256, unpacked: entry.unpacked, executable: entry.executable });
  }
  const last = await hashRegularFile(archivePath);
  if (physical.sha256 !== last.sha256 || physical.size !== last.size) throw new Error("ASAR changed during scan");
  internal.set(snapshot, { entries, dataStart, unpackedDirs });
  return snapshot;
}

export async function writeAsar(snapshot: AsarSnapshot, target: string, remove: Set<string>, edits = new Map<string, Buffer>()): Promise<void> {
  const state = internal.get(snapshot); if (!state) throw new Error("ASAR snapshot is invalid");
  const dest = resolve(target); assertSafeDirectory(dirname(dest));
  if (lstatSync(dest, { throwIfNoEntry: false }) || lstatSync(`${dest}.unpacked`, { throwIfNoEntry: false })) throw new Error("ASAR output already exists");
  for (const path of remove) if (!state.entries.some(entry => entry.path === path)) throw new Error(`Unknown ASAR removal: ${path}`);
  const sidecar = `${snapshot.archivePath}.unpacked`;
  if (remove.size === 0 && edits.size === 0) {
    copyFileSync(snapshot.archivePath, dest, constants.COPYFILE_EXCL);
    if (snapshot.sidecarExists) {
      mkdirSync(`${dest}.unpacked`);
      for (const dir of snapshot.unpackedDirectories) mkdirSync(join(`${dest}.unpacked`, ...dir.split("/")), { recursive: true });
      for (const entry of state.entries.filter(item => item.unpacked)) copyFileSync(join(sidecar, ...entry.path.split("/")), join(`${dest}.unpacked`, ...entry.path.split("/")), constants.COPYFILE_EXCL);
    }
    return;
  }
  const streams: AsarStreamType[] = snapshot.directories.map(path => ({ path, type: "directory", unpacked: state.unpackedDirs.has(path) }));
  for (const entry of state.entries) {
    if (remove.has(entry.path)) continue;
    const replacement = edits.get(entry.path);
    streams.push({ path: entry.path, type: "file", unpacked: entry.unpacked, stat: { size: replacement?.length ?? entry.size, mode: entry.executable ? 0o100755 : 0o100644 } as Stats, streamGenerator: () => replacement ? Readable.from([replacement]) : streamEntry(snapshot, entry, state.dataStart) });
  }
  await createPackageFromStreams(dest, streams);
  if (snapshot.sidecarExists) {
    mkdirSync(`${dest}.unpacked`, { recursive: true });
    for (const dir of snapshot.unpackedDirectories) mkdirSync(join(`${dest}.unpacked`, ...dir.split("/")), { recursive: true });
  }
  // The upstream writer omits executable bits on Windows. Restore them in the
  // validated output header while keeping the writer-produced payload intact.
  if (process.platform === "win32" && state.entries.some(entry => entry.executable && !remove.has(entry.path))) {
    const { fd, stat } = openArchive(dest);
    let dataStart: number; let header: Record<string, unknown>;
    try {
      const first = readExact(fd, 0, 16); const length = first.readUInt32LE(12); dataStart = 8 + first.readUInt32LE(4);
      header = JSON.parse(readExact(fd, 16, length).toString("utf8")) as Record<string, unknown>;
      checkArchive(dest, fd, stat);
    } finally { closeSync(fd); }
    for (const entry of state.entries.filter(item => item.executable && !remove.has(item.path))) {
      let node = header;
      for (const part of entry.path.split("/")) node = (node.files as Record<string, Record<string, unknown>>)[part];
      node.executable = true;
    }
    const json = Buffer.from(JSON.stringify(header)); const headerSize = 8 + Math.ceil(json.length / 4) * 4;
    const prefix = Buffer.alloc(8 + headerSize); prefix.writeUInt32LE(4, 0); prefix.writeUInt32LE(headerSize, 4); prefix.writeUInt32LE(headerSize - 4, 8); prefix.writeUInt32LE(json.length, 12); json.copy(prefix, 16);
    const temporary = `${dest}.ifla-header`;
    writeFileSync(temporary, prefix, { flag: "wx" });
    try {
      const { createWriteStream } = await import("node:fs"); const { pipeline } = await import("node:stream/promises");
      if (stat.size > dataStart) await pipeline(createReadStream(dest, { start: dataStart }), createWriteStream(temporary, { flags: "a" }));
      renameSync(temporary, dest);
    } catch (error) { try { unlinkSync(temporary); } catch {} throw error; }
  }
}
