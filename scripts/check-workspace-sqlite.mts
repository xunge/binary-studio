import { app } from 'electron'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { randomUUID, createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { ProjectManager } from '../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../src/main/project/ProjectDatabase.ts'
import type { ProjectBinary } from '../src/shared/project.ts'
async function main(): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), 'bstudio-workspace-sqlite-'))
  const manager = new ProjectManager()
  try {
    const created = await manager.create(1, 'Actual Electron multi-binary SQLite'),
      id = created.document.id
    const path = join(directory, 'project.bstudio')
    await manager.save(1, path)
    const records: ProjectBinary[] = []
    for (const name of ['demo_x86_64.elf', 'demo_aarch64.elf']) {
      const originalPath = resolve('tests/samples/generated', name),
        bytes = await readFile(originalPath)
      assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46')
      const record: ProjectBinary = {
        id: randomUUID(),
        sha256: createHash('sha256').update(bytes).digest('hex'),
        size: String(bytes.length),
        originalPath,
        importedAt: new Date().toISOString(),
        info: {
          path: originalPath,
          name,
          format: 'ELF',
          arch: bytes.readUInt16LE(18) === 183 ? 'arm' : 'x86',
          bits: 64,
          entry: `0x${bytes.readBigUInt64LE(24).toString(16)}`,
          size: String(bytes.length),
          engineVersion: 'Unanalyzed',
          decompilerAvailable: false
        }
      }
      records.push(record)
      await manager.addBinaryRecord(1, id, record)
    }
    manager.setTabs(1, id, {
      version: 1,
      tabs: records.map((b, i) => ({ binaryId: b.id, pinned: i === 0 })),
      activeBinaryId: records[1].id,
      mru: [records[1].id, records[0].id],
      closed: []
    })
    const document = manager.get(1)!.document,
      db = manager.database(1)
    await db.autosave(document)
    const runtime = await db.runtime()
    assert.equal(runtime.schemaVersion, 2)
    const names = (await readdir(directory)).filter(
      (n) => n.includes('before-v2') && n.endsWith('.bstudio')
    )
    assert.equal(names.length, 1)
    const backup = await ProjectDatabase.open(join(directory, names[0]), { readOnly: true })
    try {
      assert.equal((await backup.runtime()).schemaVersion, 1)
    } finally {
      await backup.close()
    }
    await manager.recover(1)
    await manager.save(1)
    await manager.close(1)
    const reopened = await manager.open(1, path)
    assert.equal(reopened.document.tabs?.activeBinaryId, records[1].id)
    assert.equal(reopened.document.binaries.length, 2)
    assert.equal(reopened.document.schemaVersion, 2)
    for (const record of records)
      assert.equal((await manager.checkedBinary(1, id, record.id)).binary.id, record.id)
    console.log(
      JSON.stringify({
        acceptance: 'workspace-sqlite-main-worker',
        electron: process.versions.electron,
        node: process.versions.node,
        runtime,
        binaries: records.length,
        migrationBackupVersion: 1,
        recoveredTabs: true,
        scope:
          'Real Electron Main/SQLite Worker with actual ELF bytes and controlled workspace records; no Renderer or native analysis verification'
      })
    )
  } finally {
    await manager.closeAll()
    await rm(directory, { recursive: true, force: true })
  }
}
void app.whenReady().then(async () => {
  try {
    await main()
    app.exit(0)
  } catch (error) {
    console.error(error)
    app.exit(1)
  }
})
