import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { open, lstat } from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { z } from 'zod'
import type { ArchiveManifest } from '../../../shared/archive.ts'
export const MAGIC = Buffer.from('BSTUDIOX\n')
export const LIMITS = {
  manifest: 1024 * 1024,
  files: 1024,
  file: 8 * 1024 ** 3,
  total: 16 * 1024 ** 3
}
const text = z.string().max(4096),
  id = z.string().uuid(),
  sha = z.string().regex(/^[a-f0-9]{64}$/)
const manifestSchema = z
  .object({
    format: z.literal('Binary Studio Portable'),
    version: z.literal(1),
    compression: z.literal('none'),
    projectId: id,
    projectSchemaVersion: z.union([z.literal(1), z.literal(2)]),
    binaries: z
      .array(
        z
          .object({
            id,
            sha256: sha,
            size: z.string().regex(/^\d+$/).max(24),
            originalFilename: text,
            format: text,
            architecture: text
          })
          .strict()
      )
      .max(1024),
    runs: z
      .array(
        z
          .object({
            id,
            binaryId: id,
            engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']),
            engineVersion: text,
            backendType: text,
            nativeState: z.literal('Reanalysis Required')
          })
          .strict()
      )
      .max(4096),
    includedResources: z.array(text).max(1024),
    missingDependencies: z.array(text).max(8192),
    files: z
      .array(
        z
          .object({
            path: z.string().max(512),
            kind: z.enum(['database', 'binary', 'engine']),
            size: z.number().int().nonnegative().max(LIMITS.file),
            sha256: sha,
            binaryId: id.optional(),
            runId: id.optional()
          })
          .strict()
      )
      .min(1)
      .max(LIMITS.files)
  })
  .strict()
export function validateManifest(value: unknown): ArchiveManifest {
  const m = manifestSchema.parse(value)
  let total = 0
  const seen = new Set<string>()
  const binaryIds = new Set(m.binaries.map((b) => b.id)),
    runIds = new Set(m.runs.map((r) => r.id))
  if (binaryIds.size !== m.binaries.length || runIds.size !== m.runs.length)
    throw Error('Duplicate resource identity')
  for (const run of m.runs) if (!binaryIds.has(run.binaryId)) throw Error('Unknown run binary')
  for (const f of m.files) {
    // Fixed ASCII inventory grammar excludes traversal, Unicode collisions, Windows drives,
    // ADS, reserved names, links and archive-controlled executable names.
    const expected =
      f.kind === 'database'
        ? f.path === 'project/project.bstudio' && !f.binaryId && !f.runId
        : f.kind === 'binary'
          ? f.path === `binaries/${f.binaryId}.bin` && binaryIds.has(f.binaryId!) && !f.runId
          : /^engine-projects\/[a-f0-9-]{36}\/\d+\.resource$/.test(f.path) &&
            runIds.has(f.runId!) &&
            f.path.startsWith(`engine-projects/${f.runId}/`) &&
            !f.binaryId
    if (!expected || seen.has(f.path.toLowerCase())) throw Error('Unsafe or duplicate archive path')
    if (f.kind === 'binary') {
      const binary = m.binaries.find((b) => b.id === f.binaryId)!
      if (f.sha256 !== binary.sha256 || String(f.size) !== binary.size)
        throw Error('Archive binary identity mismatch')
    }
    seen.add(f.path.toLowerCase())
    total += f.size
    if (total > LIMITS.total) throw Error('Archive total size budget exceeded')
  }
  if (m.files.filter((f) => f.kind === 'database').length !== 1)
    throw Error('Archive must contain one database')
  if (JSON.stringify(m.includedResources) !== JSON.stringify(m.files.map((f) => f.path)))
    throw Error('Included resource list differs from inventory')
  return m
}
export async function regular(path: string): Promise<FileHandle> {
  const before = await lstat(path)
  if (!before.isFile() || before.isSymbolicLink())
    throw Error('Only regular files permitted; symlinks rejected')
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  const actual = await handle.stat()
  if (!actual.isFile() || actual.ino !== before.ino || actual.dev !== before.dev) {
    await handle.close()
    throw Error('Resource changed while opening')
  }
  return handle
}
export async function writeAll(handle: FileHandle, buffer: Buffer): Promise<void> {
  for (let at = 0; at < buffer.length;) {
    const { bytesWritten } = await handle.write(buffer, at, buffer.length - at)
    if (!bytesWritten) throw Error('Archive write made no progress')
    at += bytesWritten
  }
}
export async function exact(handle: FileHandle, length: number, position: number): Promise<Buffer> {
  const bytes = Buffer.alloc(length)
  let at = 0
  while (at < length) {
    const result = await handle.read(bytes, at, length - at, position + at)
    if (!result.bytesRead) throw Error('Truncated archive')
    at += result.bytesRead
  }
  return bytes
}
export async function transfer(
  handle: FileHandle,
  start: number,
  size: number,
  check: () => void,
  output?: FileHandle,
  progress?: (bytes: number) => void
): Promise<string> {
  const hash = createHash('sha256'),
    buffer = Buffer.alloc(256 * 1024)
  for (let at = 0; at < size;) {
    check()
    const { bytesRead } = await handle.read(
      buffer,
      0,
      Math.min(buffer.length, size - at),
      start + at
    )
    if (!bytesRead) throw Error('Truncated archive resource')
    const chunk = buffer.subarray(0, bytesRead)
    hash.update(chunk)
    if (output) await writeAll(output, chunk)
    at += bytesRead
    progress?.(bytesRead)
  }
  check()
  return hash.digest('hex')
}
export async function scan(
  path: string,
  check: () => void,
  visit?: (
    m: ArchiveManifest,
    offset: number,
    handle: FileHandle,
    fingerprint: string
  ) => Promise<void>
): Promise<{ manifest: ArchiveManifest; fingerprint: string }> {
  const handle = await regular(path)
  try {
    check()
    const header = await exact(handle, MAGIC.length + 4, 0)
    if (!header.subarray(0, MAGIC.length).equals(MAGIC))
      throw Error('Unsupported archive format: ZIP/compressed containers are rejected')
    const length = header.readUInt32BE(MAGIC.length)
    if (length < 2 || length > LIMITS.manifest) throw Error('Manifest size budget exceeded')
    const json = await exact(handle, length, header.length)
    const manifest = validateManifest(JSON.parse(json.toString('utf8')))
    let offset = header.length + length
    if ((await handle.stat()).size !== offset + manifest.files.reduce((n, f) => n + f.size, 0))
      throw Error('Archive length does not match inventory')
    for (const file of manifest.files) {
      if ((await transfer(handle, offset, file.size, check)) !== file.sha256)
        throw Error(`SHA256 mismatch: ${file.path}`)
      offset += file.size
    }
    const fingerprint = createHash('sha256').update(header).update(json).digest('hex')
    check()
    if (visit) await visit(manifest, header.length + length, handle, fingerprint)
    return { manifest, fingerprint }
  } finally {
    await handle.close()
  }
}
