import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, mkdir, rm, writeFile, readFile, readdir, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { ProjectResourceManager } from '../../src/main/project/ProjectResources.ts'

async function fixture(
  run: (value: {
    projects: ProjectManager
    resources: ProjectResourceManager
    path: string
    dir: string
    root: string
    temporary: string
  }) => Promise<void>
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-resources-'))
  const projects = new ProjectManager()
  const root = join(dir, 'private')
  const resources = new ProjectResourceManager(projects, root)
  try {
    const { document } = await projects.create(1, 'Resources')
    await projects.close(1)
    const now = new Date().toISOString(),
      binaryId = randomUUID(),
      runId = randomUUID()
    document.binaries = [
      {
        id: binaryId,
        sha256: 'a'.repeat(64),
        size: '1',
        originalPath: join(dir, 'missing-binary'),
        importedAt: now,
        info: {
          path: join(dir, 'missing-binary'),
          name: 'fixture',
          format: 'elf',
          arch: 'x86',
          bits: 64,
          entry: '0x0',
          size: '1',
          engineVersion: 'fixture',
          decompilerAvailable: false
        }
      }
    ]
    document.runs = [
      {
        id: runId,
        binaryId,
        provenance: {
          binarySha256: 'a'.repeat(64),
          engineId: 'rizin',
          engineVersion: 'fixture',
          sessionId: runId,
          analysisRevision: 1,
          analysisConfigHash: 'fixture',
          elapsedMs: 0,
          cacheHit: false,
          completeness: 'partial',
          warnings: [],
          timings: {}
        },
        functions: [{ address: '0x1', name: 'saved_name', size: '1', bits: 64, type: 'function' }],
        cache: [
          {
            id: randomUUID(),
            method: 'getStrings',
            args: [],
            value: [{ value: 'saved analysis' }],
            status: 'saved',
            warnings: [],
            createdAt: now
          }
        ],
        createdAt: now,
        nativeState: 'Reanalysis Required'
      }
    ]
    document.annotations = ['function-comment', 'function-name', 'bookmark'].map((kind, i) => ({
      id: randomUUID(),
      binaryId,
      kind: kind as 'function-comment' | 'function-name' | 'bookmark',
      address: '0x1',
      content: `user record ${i}`,
      createdAt: now,
      updatedAt: now
    }))
    document.workspace = {
      layout: 'keep',
      configuration: { theme: 'orange' },
      navigationHistory: ['0x1']
    }
    document.comparisons = [
      { id: randomUUID(), matches: [{ score: 0.7 }], note: 'historical comparison' }
    ]
    const path = join(dir, 'source.bstudio')
    const db = await ProjectDatabase.open(path, { create: true })
    try {
      await db.save(document)
    } finally {
      await db.close()
    }
    await projects.open(1, path)
    const temporary = join(root, document.id, 'temporary')
    await mkdir(temporary, { recursive: true })
    await run({ projects, resources, path, dir, root, temporary })
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
}

test('cache cleanup preserves user data and saved cache until explicit save, and retains history', async () =>
  fixture(async ({ projects, resources, path }) => {
    const original = projects.get(1)!.document
    const sql = new DatabaseSync(path)
    try {
      const history = sql.prepare('SELECT * FROM edit_history ORDER BY id').all()
      const impact = await resources.preview(1, 'cache')
      assert.equal(impact.count, 1)
      await resources.clean(1, impact.token, () => {
        assert.fail('unexpected index rebuild')
      })
      const changed = projects.get(1)!.document
      assert.equal(changed.runs[0].cache.length, 0)
      assert.deepEqual(changed.annotations, original.annotations)
      assert.deepEqual(changed.runs[0].functions, original.runs[0].functions)
      assert.deepEqual(changed.workspace, original.workspace)
      assert.deepEqual(changed.comparisons, original.comparisons)
      assert.deepEqual(await projects.database(1).load(), original)
      assert.deepEqual(sql.prepare('SELECT * FROM edit_history ORDER BY id').all(), history)
      await projects.save(1)
      const saved = (await projects.database(1).load()) as typeof original
      assert.equal(saved.runs[0].cache.length, 0)
      assert.deepEqual(saved.annotations, original.annotations)
      assert.deepEqual(saved.comparisons, original.comparisons)
      assert.deepEqual(
        sql.prepare('SELECT * FROM edit_history ORDER BY id').all().slice(0, history.length),
        history
      )
      await assert.rejects(
        resources.clean(1, impact.token, () => {}),
        /expired|different/i
      )
    } finally {
      sql.close()
    }
  }))

test('cleanup tokens are owner scoped, single use, invalidated by close/reopen, and readonly rejects', async () =>
  fixture(async ({ projects, resources, path }) => {
    const impact = await resources.preview(1, 'index')
    let rebuilds = 0
    await assert.rejects(
      resources.clean(2, impact.token, () => rebuilds++),
      /different/i
    )
    await resources.clean(1, impact.token, () => rebuilds++)
    assert.equal(rebuilds, 1)
    await assert.rejects(
      resources.clean(1, impact.token, () => rebuilds++),
      /expired|different/i
    )
    const stale = await resources.preview(1, 'cache')
    await projects.close(1)
    await projects.open(1, path)
    await assert.rejects(
      resources.clean(1, stale.token, () => {}),
      /expired|different/i
    )
    await projects.close(1)
    await projects.open(1, path, true)
    await assert.rejects(resources.preview(1, 'cache'), /writable/i)
    assert.equal(rebuilds, 1)
  }))

test('temporary cleanup deletes private files while retaining adjacent user and staging files', async () =>
  fixture(async ({ resources, temporary, dir }) => {
    await writeFile(join(temporary, 'generated.tmp'), 'regenerable')
    const adjacent = join(dir, 'user.txt'),
      staging = join(dir, 'active-archive-staging')
    await writeFile(adjacent, 'keep user')
    await mkdir(staging)
    await writeFile(join(staging, 'project.bstudio'), 'keep staging')
    const impact = await resources.preview(1, 'temporary')
    assert.equal(impact.count, 1)
    assert.equal(impact.bytes, Buffer.byteLength('regenerable'))
    await resources.clean(1, impact.token, () => {})
    assert.deepEqual(await readdir(temporary), [])
    assert.equal(await readFile(adjacent, 'utf8'), 'keep user')
    assert.equal(await readFile(join(staging, 'project.bstudio'), 'utf8'), 'keep staging')
  }))

test('temporary inventory refuses symlink files and nested directories without deleting targets', async () =>
  fixture(async ({ resources, temporary, dir }) => {
    const target = join(dir, 'user.txt')
    await writeFile(target, 'protected')
    await symlink(target, join(temporary, 'alias'))
    await assert.rejects(resources.preview(1, 'temporary'), /resource type|symlink|symbolic/i)
    assert.equal(await readFile(target, 'utf8'), 'protected')
    await rm(join(temporary, 'alias'))
    await mkdir(join(temporary, 'nested'))
    await assert.rejects(resources.preview(1, 'temporary'), /resource type|directory|nested/i)
  }))

test('temporary cleanup refuses directory symlink introduced after preview', async () =>
  fixture(async ({ resources, temporary, dir }) => {
    await writeFile(join(temporary, 'generated.tmp'), 'private')
    const impact = await resources.preview(1, 'temporary')
    await rm(temporary, { recursive: true })
    const external = join(dir, 'external')
    await mkdir(external)
    await writeFile(join(external, 'user.txt'), 'must survive')
    await symlink(external, temporary)
    await assert.rejects(
      resources.clean(1, impact.token, () => {}),
      /symlink|symbolic|directory|private|changed|resource/i
    )
    assert.equal(await readFile(join(external, 'user.txt'), 'utf8'), 'must survive')
  }))

test('temporary inventory budget rejects 2049 files without deleting any', async () =>
  fixture(async ({ resources, temporary }) => {
    await Promise.all(
      Array.from({ length: 2049 }, (_, i) => writeFile(join(temporary, `${i}.tmp`), 'x'))
    )
    await assert.rejects(resources.preview(1, 'temporary'), /budget/i)
    assert.equal((await readdir(temporary)).length, 2049)
  }))

test('temporary inventory rejects symlinked project parent without traversing outside private root', async () =>
  fixture(async ({ resources, temporary, dir }) => {
    const { dirname } = await import('node:path')
    const projectDirectory = dirname(temporary)
    await rm(projectDirectory, { recursive: true })
    const external = join(dir, 'external-project')
    await mkdir(join(external, 'temporary'), { recursive: true })
    await writeFile(join(external, 'temporary', 'user.txt'), 'external protected')
    await symlink(external, projectDirectory)
    await assert.rejects(
      resources.preview(1, 'temporary'),
      /symlink|symbolic|directory|private|resource/i
    )
    assert.equal(
      await readFile(join(external, 'temporary', 'user.txt'), 'utf8'),
      'external protected'
    )
  }))

test('temporary cleanup requires a fresh confirmation if files change after preview', async () =>
  fixture(async ({ resources, temporary }) => {
    await writeFile(join(temporary, 'original.tmp'), 'original')
    const approval = await resources.preview(1, 'temporary')
    await writeFile(join(temporary, 'new.tmp'), 'created after preview')
    await assert.rejects(
      resources.clean(1, approval.token, () => {}),
      /changed|review/i
    )
    assert.equal(await readFile(join(temporary, 'original.tmp'), 'utf8'), 'original')
    assert.equal(await readFile(join(temporary, 'new.tmp'), 'utf8'), 'created after preview')
  }))

test('expired cleanup confirmation rejects without modifying saved records', async (context) =>
  fixture(async ({ projects, resources }) => {
    const original = projects.get(1)!.document
    const approval = await resources.preview(1, 'cache')
    context.mock.timers.enable({ apis: ['Date'], now: Date.now() })
    context.mock.timers.tick(60001)
    try {
      await assert.rejects(
        resources.clean(1, approval.token, () => {}),
        /expired/i
      )
      assert.deepEqual(projects.get(1)!.document, original)
      assert.deepEqual(await projects.database(1).load(), original)
    } finally {
      context.mock.timers.reset()
    }
  }))

test('preview cannot issue a new-project cleanup token after close/reopen during resource I/O', async () =>
  fixture(async ({ projects, resources, path }) => {
    const db = projects.database(1)
    const original = db.resourceUsage.bind(db)
    let entered!: () => void, release!: () => void
    const reached = new Promise<void>((resolve) => {
      entered = resolve
    })
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    db.resourceUsage = async () => {
      const usage = await original()
      entered()
      await gate
      return usage
    }
    const preview = resources.preview(1, 'cache')
    await reached
    try {
      await projects.close(1)
      await projects.open(1, path)
    } finally {
      release()
    }
    await assert.rejects(preview, /changed|different|expired/i)
    assert.equal(projects.get(1)!.document.runs[0].cache.length, 1)
  }))

test('temporary cleanup stops if the same project is reopened during inventory I/O', async () =>
  fixture(async ({ projects, resources, path, temporary }) => {
    await writeFile(join(temporary, 'retained.tmp'), 'must survive reopen')
    const approval = await resources.preview(1, 'temporary')
    // Delay a real filesystem inventory result to reproduce the asynchronous close boundary.
    type Inventory = (
      path: string
    ) => Promise<Array<{ path: string; bytes: number; identity: string }>>
    const service = resources as unknown as { inventory: Inventory }
    const original = service.inventory.bind(resources)
    let entered!: () => void, release!: () => void
    const reached = new Promise<void>((resolve) => {
      entered = resolve
    })
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    let first = true
    service.inventory = async (value) => {
      const actual = await original(value)
      if (first) {
        first = false
        entered()
        await gate
      }
      return actual
    }
    const cleanup = resources.clean(1, approval.token, () => {})
    await reached
    try {
      await projects.close(1)
      await projects.open(1, path)
    } finally {
      release()
    }
    await assert.rejects(cleanup, /changed|different|expired/i)
    assert.equal(await readFile(join(temporary, 'retained.tmp'), 'utf8'), 'must survive reopen')
  }))

test(
  'allowed 2048-file cleanup completes without cloning the project for every file',
  { timeout: 10000 },
  async () =>
    fixture(async ({ projects, resources, temporary, dir }) => {
      await Promise.all(
        Array.from({ length: 2048 }, (_, i) => writeFile(join(temporary, `${i}.tmp`), 'x'))
      )
      const adjacent = join(dir, 'retained-user-file')
      await writeFile(adjacent, 'user data')
      const approval = await resources.preview(1, 'temporary')
      assert.equal(approval.count, 2048)
      const original = projects.get.bind(projects)
      let clones = 0
      projects.get = (owner) => {
        // get() clones the full saved document. Stop runaway repeated clones promptly.
        if (++clones > 8) throw Error('Cleanup exceeds project-document cloning budget')
        return original(owner)
      }
      try {
        await resources.clean(1, approval.token, () => {})
      } finally {
        projects.get = original
      }
      assert.ok(clones <= 4)
      assert.deepEqual(await readdir(temporary), [])
      assert.equal(await readFile(adjacent, 'utf8'), 'user data')
    })
)

test('cache cleanup approval rejects changed cache inventory without touching protected data', async () =>
  fixture(async ({ projects, resources }) => {
    const before = projects.get(1)!
    const preview = await resources.preview(1, 'cache')
    await projects.clearCache(1)
    await assert.rejects(
      resources.clean(1, preview.token, () => {}),
      /inventory changed/
    )
    const after = projects.get(1)!
    assert.deepEqual(after.document.annotations, before.document.annotations)
    assert.deepEqual(after.document.comparisons, before.document.comparisons)
    assert.deepEqual(after.document.workspace, before.document.workspace)
  }))
