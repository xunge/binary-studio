import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtemp, mkdir, rm } from 'node:fs/promises'
import { openSync, writeSync, closeSync, fsyncSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { payload } from './fixture.ts'

// Opt-in standalone command. Unsupported hosts fail explicitly; this is never a skipped pass.
test(
  'actual filesystem ENOSPC on a private bounded 16 MiB mounted image preserves last committed project',
  { timeout: 60000 },
  async () => {
    assert.equal(
      process.platform,
      'darwin',
      'Physical ENOSPC fixture requires macOS hdiutil; use page-quota fault test elsewhere'
    )
    const directory = await mkdtemp(join(tmpdir(), 'bstudio-enospc-'))
    const image = join(directory, 'bounded.sparseimage')
    const mount = join(directory, 'volume')
    await mkdir(mount)
    let mounted = false
    let db: ProjectDatabase | undefined
    try {
      execFileSync(
        '/usr/bin/hdiutil',
        [
          'create',
          '-size',
          '16m',
          '-fs',
          'HFS+',
          '-type',
          'SPARSE',
          '-volname',
          'BSTUDIO_ENOSPC',
          image
        ],
        { timeout: 20000 }
      )
      execFileSync('/usr/bin/hdiutil', ['attach', '-nobrowse', '-mountpoint', mount, image], {
        timeout: 20000
      })
      mounted = true
      const path = join(mount, 'project.bstudio')
      db = await ProjectDatabase.open(path, { create: true })
      await db.save(payload(0))
      const filler = join(mount, 'bounded-filler')
      const fd = openSync(filler, 'wx')
      let written = 0
      let full = false
      try {
        const chunk = Buffer.alloc(64 * 1024, 0x5a)
        // This volume has a hard image size cap; stop after 16 MiB even if setup is broken.
        while (written <= 16 * 1024 * 1024) written += writeSync(fd, chunk)
        fsyncSync(fd)
      } catch (error) {
        assert.equal((error as NodeJS.ErrnoException).code, 'ENOSPC')
        full = true
      } finally {
        closeSync(fd)
      }
      assert.equal(
        full,
        true,
        'Filler must encounter actual kernel ENOSPC on the private mounted volume'
      )
      await assert.rejects(
        db.save({ ...payload(1), workspace: { pressure: 'x'.repeat(2 * 1024 * 1024) } }),
        /full|space|disk/i
      )
      await rm(filler)
      assert.deepEqual(await db.load(), payload(0))
      await db.close()
      db = undefined
      const sql = new DatabaseSync(path, { readOnly: true })
      try {
        assert.deepEqual(
          sql
            .prepare('PRAGMA integrity_check')
            .all()
            .map((row) => row.integrity_check),
          ['ok']
        )
        assert.deepEqual(sql.prepare('PRAGMA foreign_key_check').all(), [])
      } finally {
        sql.close()
      }
      db = await ProjectDatabase.open(path)
      assert.deepEqual(await db.load(), payload(0))
      await db.save(payload(2))
      assert.deepEqual(await db.load(), payload(2))
      console.log(
        JSON.stringify({
          evidence: 'kernel-ENOSPC-bounded-mounted-image',
          fillerBytes: written,
          hostDiskFilled: false,
          lastCommittedRestored: true,
          subsequentSaveSucceeded: true
        })
      )
    } finally {
      await db?.close()
      if (mounted) execFileSync('/usr/bin/hdiutil', ['detach', mount], { timeout: 20000 })
      await rm(directory, { recursive: true, force: true })
    }
  }
)
