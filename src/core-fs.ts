import fs, { type Stats } from 'node:fs';
import { createRequire } from 'node:module';
// In Electron, hash physical archive bytes without changing process.noAsar globally.
export const physicalFs: typeof fs = process.versions.electron
  ? createRequire(import.meta.url)('original-fs') : fs;
const { closeSync, constants, createReadStream, fstatSync, lstatSync, openSync,
  readFileSync, readSync, realpathSync } = physicalFs;
import { createHash } from "node:crypto";
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

/** Resolve an existing directory after rejecting symbolic links in its path. */
export function assertSafeDirectory(path: string): string {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  const components = relative(root, absolute).split(sep).filter(Boolean);

  for (const component of components) {
    current = join(current, component);
    const entry = lstatSync(current);
    if (entry.isSymbolicLink() || !entry.isDirectory()) {
      throw new Error(`Directory path contains a link or non-directory: ${current}`);
    }
  }

  const rootStats = lstatSync(root);
  if (rootStats.isSymbolicLink() || !rootStats.isDirectory()) {
    throw new Error(`Invalid directory root: ${root}`);
  }
  return realpathSync.native(absolute);
}

// Adapted from BLA's path containment check in src/core/output-path.ts.
export function containsPath(parent: string, path: string): boolean {
  const rel = relative(parent, path);
  return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`);
}

/** Resolve a portable, new output path beneath an existing safe directory. */
export function assertNewOutputPath(output: string): string {
  const resolvedOutput = resolve(output);
  const parent = assertSafeDirectory(dirname(resolvedOutput));
  const name = basename(resolvedOutput);
  if (
    name !== name.normalize("NFC") ||
    /[<>:"/\\|?*\x00-\x1f]/u.test(name) ||
    /[. ]$/u.test(name) ||
    /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .]|$)/iu.test(name)
  ) {
    throw new Error(`Output name is not portable: ${name}`);
  }
  const destination = join(parent, name);

  try {
    lstatSync(destination);
    throw new Error(`Output already exists: ${destination}`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  return destination;
}

/** Resolve a new output directory outside the input directory. */
export function assertSafeOutputPath(input: string, output: string): string {
  const source = assertSafeDirectory(input);
  const destination = assertNewOutputPath(output);
  if (containsPath(source, destination) || containsPath(destination, source)) {
    throw new Error("Output must be separate from the input directory");
  }
  return destination;
}

// Adapted from BLA's config file identity checks in src/core/config.ts.
function sameFile(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
    a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}

export function openRegularFile(path: string): { absolute: string; fd: number; opened: Stats } {
  const absolute = resolve(path);
  assertSafeDirectory(dirname(absolute));
  const expected = lstatSync(absolute);
  if (expected.isSymbolicLink() || !expected.isFile()) {
    throw new Error(`Not a regular file: ${absolute}`);
  }
  const fd = openSync(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || !sameFile(expected, opened)) {
      throw new Error(`File changed while opening: ${absolute}`);
    }
    return { absolute, fd, opened };
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

function assertUnchanged(absolute: string, fd: number, opened: Stats): void {
  const after = fstatSync(fd);
  const current = lstatSync(absolute);
  if (!current.isFile() || current.isSymbolicLink() || !sameFile(opened, after) || !sameFile(after, current)) {
    throw new Error(`File changed while reading: ${absolute}`);
  }
}

/** Read a regular file without accepting a link or a changing file. */
export function readRegularFile(path: string, maxBytes?: number): Buffer {
  if (maxBytes !== undefined && (!Number.isSafeInteger(maxBytes) || maxBytes < 0)) {
    throw new Error("Invalid file size limit");
  }
  const { absolute, fd, opened } = openRegularFile(path);
  try {
    if (maxBytes !== undefined && opened.size > maxBytes) {
      throw new Error(`File exceeds size limit: ${absolute}`);
    }

    let contents: Buffer;
    if (maxBytes === undefined) {
      contents = readFileSync(fd);
    } else {
      const chunks: Buffer[] = [];
      let length = 0;
      while (true) {
        const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes - length + 1));
        const count = readSync(fd, chunk, 0, chunk.length, null);
        if (count === 0) break;
        length += count;
        if (length > maxBytes) throw new Error(`File exceeds size limit: ${absolute}`);
        chunks.push(chunk.subarray(0, count));
      }
      contents = Buffer.concat(chunks, length);
    }

    assertUnchanged(absolute, fd, opened);
    return contents;
  } finally {
    closeSync(fd);
  }
}

/** Hash an opened regular file in bounded chunks and verify its identity. */
export async function hashRegularFile(path: string): Promise<{ size: number; sha256: string }> {
  const { absolute, fd, opened } = openRegularFile(path);
  try {
    const hash = createHash("sha256");
    let size = 0;
    const stream = createReadStream(absolute, { fd, autoClose: false });
    for await (const chunk of stream) {
      const bytes = chunk as Buffer;
      size += bytes.length;
      hash.update(bytes);
    }
    assertUnchanged(absolute, fd, opened);
    if (size !== opened.size) throw new Error(`File changed while reading: ${absolute}`);
    return { size, sha256: hash.digest("hex") };
  } finally {
    closeSync(fd);
  }
}

export function readPrefix(path: string, length: number): Buffer {
  const { absolute, fd, opened } = openRegularFile(path);
  try {
    const bytes = Buffer.alloc(Math.min(length, opened.size));
    let pos = 0;
    while (pos < bytes.length) {
      const count = readSync(fd, bytes, pos, bytes.length - pos, pos);
      if (!count) throw new Error('Truncated file');
      pos += count;
    }
    assertUnchanged(absolute, fd, opened);
    return bytes;
  } finally { closeSync(fd); }
}
