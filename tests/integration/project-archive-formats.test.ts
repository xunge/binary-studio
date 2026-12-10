import test from 'node:test'
import assert from 'node:assert/strict'
import { copyFile, mkdtemp, readFile, rm } from 'node:fs/promises'
import { randomUUID, createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { ProjectArchive } from '../../src/main/project/archive/ProjectArchive.ts'

async function done(
  service: ProjectArchive,
  id: string
): Promise<ReturnType<ProjectArchive['get']>> {
  for (let i = 0; i < 2000; i++) {
    const task = service.get(4, id)
    if (task.state !== 'running') return task
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  throw Error('Archive format roundtrip timed out')
}
// Real compiler-generated linked binaries; inspected as data and never executed.
// Project records are controlled archive fixtures, not simulated native analysis results.
for (const [sample, format, arch] of [
  ['demo_arm64_O0', 'Mach-O', 'arm64'],
  ['demo_x86_64.elf', 'ELF', 'x86_64'],
  ['demo_x86_64.exe', 'PE', 'x86_64']
])
  test(`portable archive relocates and preserves real ${arch} ${format} binary and user records`, async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-format-'))
    const projects = new ProjectManager(),
      service = new ProjectArchive(projects)
    try {
      const fixture = new URL(`../samples/generated/${sample}`, import.meta.url).pathname
      const bytes = await readFile(fixture)
      if (format === 'Mach-O') {
        assert.equal(bytes.readUInt32LE(0), 0xfeedfacf)
        assert.equal(bytes.readUInt32LE(4), 0x0100000c)
      } else if (format === 'ELF') {
        assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46')
        assert.equal(bytes[4], 2)
        assert.equal(bytes.readUInt16LE(18), 62)
      } else {
        assert.equal(bytes.subarray(0, 2).toString(), 'MZ')
        const pe = bytes.readUInt32LE(0x3c)
        assert.equal(bytes.subarray(pe, pe + 4).toString('hex'), '50450000')
        assert.equal(bytes.readUInt16LE(pe + 4), 0x8664)
      }
      const original = join(dir, sample),
        relocated = join(dir, `relocated-${sample}`)
      await copyFile(fixture, original)
      await copyFile(fixture, relocated)
      const { document } = await projects.create(4, `Real ${format} portable fixture`)
      await projects.close(4)
      const id = randomUUID(),
        now = new Date().toISOString(),
        sha = createHash('sha256').update(bytes).digest('hex')
      document.binaries = [
        {
          id,
          sha256: sha,
          size: String(bytes.length),
          originalPath: original,
          info: {
            path: original,
            name: sample,
            format,
            arch,
            bits: 64,
            entry: '0x0',
            size: String(bytes.length),
            engineVersion: 'archive fixture metadata; no analysis executed',
            decompilerAvailable: false
          },
          importedAt: now
        }
      ]
      document.annotations = [
        {
          id: randomUUID(),
          binaryId: id,
          kind: 'bookmark',
          address: '0x0',
          content: `User bookmark for real ${format} fixture`,
          createdAt: now,
          updatedAt: now
        }
      ]
      document.workspace = { binaryFormat: format }
      const saved = join(dir, 'source.bstudio'),
        db = await ProjectDatabase.open(saved, { create: true })
      try {
        await db.save(document)
      } finally {
        await db.close()
      }
      await projects.open(4, saved)
      await projects.relocate(4, relocated)
      await rm(original)
      const archive = join(dir, 'portable.bstudiox')
      const exported = await done(
        service,
        service.startExport(4, archive, { includeOriginalBinary: true }).id
      )
      assert.equal(exported.state, 'completed', exported.error)
      const preview = await service.preview(archive)
      assert.equal(preview.binaryBytes, bytes.length)
      assert.equal(preview.manifest.binaries[0].sha256, sha)
      assert.equal(preview.manifest.binaries[0].format, format)
      const imported = await done(
        service,
        service.startImport(4, archive, join(dir, 'imported'), preview.token).id
      )
      assert.equal(imported.state, 'completed', imported.error)
      await service.close(4)
      await projects.close(4)
      await rm(relocated)
      const reopened = await projects.open(4, imported.path!)
      assert.equal(reopened.binaryStatus, 'verified')
      assert.equal(reopened.document.binaries[0].id, id)
      assert.equal(reopened.document.binaries[0].sha256, sha)
      assert.deepEqual(reopened.document.annotations, document.annotations)
      assert.deepEqual(reopened.document.workspace, document.workspace)
      assert.deepEqual(await readFile(reopened.resolvedBinaryPath!), bytes)
    } finally {
      await service.close(4)
      await projects.closeAll()
      await rm(dir, { recursive: true, force: true })
    }
  })
