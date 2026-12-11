import { randomUUID } from 'node:crypto'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { mkdtemp, open, rm, link, lstat, mkdir, rename, rmdir } from 'node:fs/promises'
import type { ProjectManager } from '../ProjectManager.ts'
import { ProjectDatabase } from '../ProjectDatabase.ts'
import { parseProjectDocument } from '../../../shared/project-schema.ts'
import type { ProjectDocument } from '../../../shared/project.ts'
import type {
  ArchiveTask,
  ArchiveOptions,
  ArchivePreview,
  ArchiveManifest,
  ArchiveFile
} from '../../../shared/archive.ts'
import { MAGIC, LIMITS, scan, regular, transfer, writeAll, validateManifest } from './container.ts'
class Cancelled extends Error {}
function validPath(path: string): void {
  if (typeof path !== 'string' || !isAbsolute(path) || path.length > 4096 || path.includes('\0'))
    throw Error('Invalid absolute archive path')
}
async function absent(path: string): Promise<void> {
  try {
    await lstat(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return
    throw error
  }
  throw Error('Destination already exists; archive operations never overwrite')
}
function metadata(
  doc: ProjectDocument
): Pick<ArchiveManifest, 'projectId' | 'projectSchemaVersion' | 'binaries' | 'runs'> {
  return {
    projectId: doc.id,
    projectSchemaVersion: doc.schemaVersion,
    binaries: doc.binaries.map((b) => ({
      id: b.id,
      sha256: b.sha256,
      size: b.size,
      originalFilename: b.originalFilename ?? b.originalPath.split(/[\\/]/).at(-1) ?? '',
      format: b.info.format,
      architecture: b.info.arch
    })),
    runs: doc.runs.map((r) => ({
      id: r.id,
      binaryId: r.binaryId,
      engineId: r.provenance.engineId,
      engineVersion: r.provenance.engineVersion,
      backendType: r.provenance.backendType ?? 'unknown',
      nativeState: 'Reanalysis Required'
    }))
  }
}
export class ProjectArchive {
  private static active?: string
  private readonly projects: ProjectManager
  private readonly tasks = new Map<string, ArchiveTask>()
  private readonly completions = new Map<string, Promise<void>>()
  private readonly previews = new Map<
    string,
    { path: string; fingerprint: string; expires: number }
  >()
  onUpdate?: (task: ArchiveTask) => void
  constructor(projects: ProjectManager) {
    this.projects = projects
  }
  get(owner: number, id: string): ArchiveTask {
    const task = this.tasks.get(id)
    if (!task || task.owner !== owner) throw Error('Unknown archive task for owner')
    return structuredClone(task)
  }
  cancel(owner: number, id: string): ArchiveTask {
    this.get(owner, id)
    const task = this.tasks.get(id)!
    if (task.state === 'running' && !task.cancelRequested) {
      task.cancelRequested = true
      this.emit(task)
    }
    return structuredClone(task)
  }
  async close(owner: number): Promise<void> {
    const pending: Promise<void>[] = []
    for (const task of this.tasks.values()) {
      if (task.owner !== owner || task.state !== 'running') continue
      const completion = this.completions.get(task.id)
      if (completion) pending.push(completion)
      this.cancel(owner, task.id)
    }
    await Promise.all(pending)
  }
  private emit(task: ArchiveTask): void {
    try {
      this.onUpdate?.(structuredClone(task))
    } catch {
      /* Observers cannot interrupt cleanup. */
    }
  }
  private check(task: ArchiveTask): void {
    if (task.cancelRequested) throw new Cancelled('Archive operation cancelled')
  }
  private start(
    owner: number,
    kind: ArchiveTask['kind'],
    run: (task: ArchiveTask) => Promise<void>
  ): ArchiveTask {
    if (ProjectArchive.active) throw Error('Only one archive task may be active')
    if (!Number.isSafeInteger(owner)) throw Error('Invalid owner')
    while (this.tasks.size >= 64) this.tasks.delete(this.tasks.keys().next().value!)
    const task: ArchiveTask = {
      id: randomUUID(),
      owner,
      kind,
      state: 'running',
      completedBytes: 0,
      totalBytes: 0,
      cancelRequested: false,
      warnings: [],
      startedAt: new Date().toISOString()
    }
    this.tasks.set(task.id, task)
    ProjectArchive.active = task.id
    let complete = (): void => {}
    this.completions.set(
      task.id,
      new Promise<void>((resolve) => {
        complete = resolve
      })
    )
    queueMicrotask(
      () =>
        void (async () => {
          try {
            this.check(task)
            await run(task)
            task.state = 'completed'
          } catch (error) {
            task.state = error instanceof Cancelled ? 'cancelled' : 'failed'
            task.error = String(error instanceof Error ? error.message : error).slice(0, 2048)
          } finally {
            task.finishedAt = new Date().toISOString()
            if (ProjectArchive.active === task.id) ProjectArchive.active = undefined
            this.emit(task)
            this.completions.delete(task.id)
            complete()
          }
        })()
    )
    this.emit(task)
    return structuredClone(task)
  }
  async preview(path: string, signal?: AbortSignal): Promise<ArchivePreview> {
    validPath(path)
    const check = (): void => {
      if (signal?.aborted) throw new Cancelled('Archive preview cancelled')
    }
    const { manifest, fingerprint } = await scan(path, check)
    check()
    while (this.previews.size >= 32) this.previews.delete(this.previews.keys().next().value!)
    const token = randomUUID()
    this.previews.set(token, {
      path: resolve(path),
      fingerprint,
      expires: Date.now() + 15 * 60 * 1000
    })
    const size = (kind: ArchiveFile['kind']): number =>
      manifest.files.filter((f) => f.kind === kind).reduce((n, f) => n + f.size, 0)
    return {
      token,
      manifest,
      totalBytes: size('database') + size('binary') + size('engine'),
      databaseBytes: size('database'),
      binaryBytes: size('binary'),
      engineBytes: size('engine'),
      verification: 'verified',
      warnings: [
        ...manifest.missingDependencies,
        'Engine availability unknown until local detection; native engine sessions require reanalysis'
      ]
    }
  }
  startExport(owner: number, destination: string, options: ArchiveOptions = {}): ArchiveTask {
    validPath(destination)
    if (!destination.toLowerCase().endsWith('.bstudiox'))
      throw Error('Portable archive extension must be .bstudiox')
    const handle = this.projects.get(owner)
    if (!handle?.path) throw Error('Save the project before portable export')
    if (
      options.binaryIds &&
      (options.binaryIds.length > 32 ||
        options.binaryIds.some((id) => !handle.document.binaries.some((b) => b.id === id)))
    )
      throw Error('Unknown archive binary selection')
    const projectId = handle.document.id,
      epoch = this.projects.epoch(owner)
    const checkProject = (task: ArchiveTask): void => {
      this.check(task)
      // Epoch changes invalidate a closed/replaced session without cloning the entire
      // saved cache document on every bounded file read. The backup identity is checked once.
      if (this.projects.epoch(owner) !== epoch) throw new Cancelled('Project closed or replaced')
    }
    return this.start(owner, 'archive-export', async (task) => {
      let stage: string | undefined
      try {
        await absent(destination)
        checkProject(task)
        stage = await mkdtemp(join(dirname(destination), '.binary-studio-archive-'))
        const backup = join(stage, 'backup.bstudio')
        await this.projects.backup(owner, backup)
        checkProject(task)
        const source = await ProjectDatabase.open(backup, { readOnly: true })
        let doc: ProjectDocument
        try {
          doc = parseProjectDocument(await source.load())
        } finally {
          await source.close()
        }
        if (doc.id !== projectId) throw Error('Saved project identity changed')
        const cleanPath = join(stage, 'project.bstudio'),
          clean = await ProjectDatabase.open(cleanPath, { create: true })
        try {
          await clean.save(doc)
        } finally {
          await clean.close()
        }
        const files: ArchiveFile[] = [],
          paths = new Map<string, string>(),
          missing: string[] = []
        const add = async (
          path: string,
          file: Omit<ArchiveFile, 'size' | 'sha256'>
        ): Promise<void> => {
          checkProject(task)
          const input = await regular(path)
          try {
            const size = (await input.stat()).size
            if (size > LIMITS.file) throw Error('Resource size budget exceeded')
            const sha256 = await transfer(input, 0, size, () => checkProject(task))
            files.push({ ...file, size, sha256 })
            paths.set(file.path, path)
          } finally {
            await input.close()
          }
        }
        await add(cleanPath, { path: 'project/project.bstudio', kind: 'database' })
        for (const binary of doc.binaries) {
          if (
            options.includeOriginalBinary &&
            (!options.binaryIds || options.binaryIds.includes(binary.id))
          ) {
            // Capture the verified relocation that existed when this task started.
            // A dirty relocation may differ from the explicitly saved document; byte identity
            // is checked against the saved binary before its cache can travel with it.
            const currentBinary = handle.document.binaries.find(
              (row) =>
                row.id === binary.id && row.sha256 === binary.sha256 && row.size === binary.size
            )
            const isResolved =
              handle.binaryStatus === 'verified' &&
              handle.document.binaries.length === 1 &&
              handle.document.binaries[0]?.id === binary.id
            const binaryPath =
              (handle.binaryStates?.[binary.id]?.status === 'verified'
                ? handle.binaryStates[binary.id].resolvedPath
                : undefined) ??
              (isResolved ? handle.resolvedBinaryPath : undefined) ??
              currentBinary?.originalPath ??
              binary.originalPath
            try {
              await add(binaryPath, {
                path: `binaries/${binary.id}.bin`,
                kind: 'binary',
                binaryId: binary.id
              })
            } catch (error) {
              if (
                options.skipMissingBinaries &&
                (error as NodeJS.ErrnoException).code === 'ENOENT'
              ) {
                missing.push(`Original binary missing: ${binary.id}`)
                continue
              }
              throw error
            }
            const file = files.at(-1)!
            if (file.sha256 !== binary.sha256 || String(file.size) !== binary.size)
              throw Error(
                'Original binary SHA256 or size mismatch; import changed binary independently'
              )
          } else missing.push(`Original binary not included: ${binary.id}`)
        }
        if (options.includeEngineResources) {
          for (const [index, resource] of (options.engineResources ?? []).entries()) {
            if (!doc.runs.some((r) => r.id === resource.runId))
              throw Error('Unknown native engine analysis run')
            await add(resource.path, {
              path: `engine-projects/${resource.runId}/${index}.resource`,
              kind: 'engine',
              runId: resource.runId
            })
          }
          if (!options.engineResources?.length)
            missing.push('No durable native engine resources available from current engines')
        }
        for (const run of doc.runs)
          missing.push(
            `Reanalysis Required: ${run.provenance.engineId} ${run.provenance.engineVersion}, run ${run.id}`
          )
        const manifest = validateManifest({
          format: 'Binary Studio Portable',
          version: 1,
          compression: 'none',
          ...metadata(doc),
          files,
          includedResources: files.map((f) => f.path),
          missingDependencies: missing
        })
        const json = Buffer.from(JSON.stringify(manifest))
        if (json.length > LIMITS.manifest) throw Error('Manifest size budget exceeded')
        const header = Buffer.alloc(MAGIC.length + 4)
        MAGIC.copy(header)
        header.writeUInt32BE(json.length, MAGIC.length)
        task.totalBytes = files.reduce((n, f) => n + f.size, 0)
        task.warnings.push('Saved version only; unsaved recovery excluded', ...missing)
        const outputPath = join(stage, 'output.bstudiox'),
          output = await open(outputPath, 'wx', 0o600)
        try {
          await writeAll(output, header)
          await writeAll(output, json)
          for (const file of files) {
            const input = await regular(paths.get(file.path)!)
            try {
              const hash = await transfer(
                input,
                0,
                file.size,
                () => checkProject(task),
                output,
                (bytes) => {
                  task.completedBytes += bytes
                  this.emit(task)
                }
              )
              if (hash !== file.sha256 || (await input.stat()).size !== file.size)
                throw Error('Resource changed during archive export')
            } finally {
              await input.close()
            }
          }
          await output.sync()
        } finally {
          await output.close()
        }
        await scan(outputPath, () => checkProject(task))
        checkProject(task)
        await link(outputPath, destination)
        task.path = destination
      } finally {
        if (stage) await rm(stage, { recursive: true, force: true })
      }
    })
  }
  startImport(owner: number, path: string, destination: string, token: string): ArchiveTask {
    validPath(path)
    validPath(destination)
    const approved = this.previews.get(token)
    if (!approved || approved.path !== resolve(path) || approved.expires < Date.now())
      throw Error('A current verified preview is required before import')
    this.previews.delete(token)
    return this.start(owner, 'archive-import', async (task) => {
      let stage: string | undefined,
        reserved = false
      try {
        await absent(destination)
        this.check(task)
        stage = await mkdtemp(join(dirname(destination), '.binary-studio-archive-'))
        const { fingerprint } = await scan(
          path,
          () => this.check(task),
          async (manifest, offset, input, fingerprint) => {
            // Bind approval before any extraction. scan() verified every resource on this same handle.
            if (fingerprint !== approved.fingerprint) throw Error('Archive changed since preview')
            task.totalBytes = manifest.files.reduce((n, f) => n + f.size, 0)
            for (const file of manifest.files) {
              const target = join(stage!, file.path)
              await mkdir(dirname(target), { recursive: true, mode: 0o700 })
              const output = await open(target, 'wx', 0o600)
              try {
                const hash = await transfer(
                  input,
                  offset,
                  file.size,
                  () => this.check(task),
                  output,
                  (bytes) => {
                    task.completedBytes += bytes
                    this.emit(task)
                  }
                )
                if (hash !== file.sha256)
                  throw Error(`SHA256 mismatch during extraction: ${file.path}`)
                await output.sync()
              } finally {
                await output.close()
              }
              offset += file.size
            }
            const dbPath = join(stage!, 'project/project.bstudio'),
              db = await ProjectDatabase.open(dbPath, { readOnly: true })
            let doc: ProjectDocument
            try {
              doc = parseProjectDocument(await db.load())
            } finally {
              await db.close()
            }
            {
              if (
                JSON.stringify(metadata(doc)) !==
                JSON.stringify({
                  projectId: manifest.projectId,
                  projectSchemaVersion: manifest.projectSchemaVersion,
                  binaries: manifest.binaries,
                  runs: manifest.runs
                })
              )
                throw Error('Manifest and database identities differ')
              for (const binary of doc.binaries) {
                if (doc.schemaVersion === 2)
                  binary.originalFilename ??= manifest.binaries.find(
                    (b) => b.id === binary.id
                  )?.originalFilename
                const file = manifest.files.find(
                  (f) => f.kind === 'binary' && f.binaryId === binary.id
                )
                if (file) {
                  if (file.sha256 !== binary.sha256 || String(file.size) !== binary.size)
                    throw Error('Embedded binary SHA256 or size differs from analysis identity')
                  binary.originalPath = join(destination, file.path)
                  binary.relativePath = relative(join(destination, 'project'), binary.originalPath)
                  binary.info.path = binary.originalPath
                }
              }
              for (const run of doc.runs) run.nativeState = 'Reanalysis Required'
              const canonicalPath = join(stage!, 'canonical.bstudio')
              const canonical = await ProjectDatabase.open(canonicalPath, { create: true })
              try {
                await canonical.save(doc)
              } finally {
                await canonical.close()
              }
              await rm(dbPath)
              await rename(canonicalPath, dbPath)
            }
            task.warnings.push(
              ...manifest.missingDependencies,
              'Public caches preserved; native sessions require reanalysis'
            )
          }
        )
        if (fingerprint !== approved.fingerprint) throw Error('Archive changed since preview')
        this.check(task)
        // POSIX rename can replace an empty directory: reserve an absent destination first.
        // Windows MoveFileEx rejects an existing destination directory, including our own
        // reservation, so publish to an absent destination there. A racing existing directory
        // also fails rather than being replaced. Windows runtime validation is a separate check.
        // The destination parent is trusted local storage selected by Main.
        if (process.platform === 'win32') await absent(destination)
        else {
          await mkdir(destination, { mode: 0o700 })
          reserved = true
        }
        this.check(task)
        await rename(stage, destination)
        stage = undefined
        reserved = false
        task.path = join(destination, 'project/project.bstudio')
      } finally {
        if (stage) await rm(stage, { recursive: true, force: true })
        if (reserved) await rmdir(destination)
      }
    })
  }
}
