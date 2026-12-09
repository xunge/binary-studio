import { randomUUID } from 'node:crypto'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { lstat, stat, realpath, mkdtemp, open, link, rm, rename } from 'node:fs/promises'
import type { ProjectManager } from './ProjectManager.ts'
import { ProjectDatabase } from './ProjectDatabase.ts'
import type { ProjectHandle } from '../../shared/project.ts'

export type ProjectExportKind = 'snapshot' | 'annotations' | 'cache'
export interface ProjectExportTask {
  id: string
  owner: number
  kind: ProjectExportKind
  state: 'running' | 'completed' | 'cancelled' | 'failed'
  path?: string
  bytes?: number
  error?: string
  warnings: string[]
  startedAt: string
  finishedAt?: string
  cancelRequested: boolean
}
const MAX_JSON = 128 * 1024 * 1024
// Yield bounded JSON tokens so escaping or indentation cannot allocate an unbounded output.
function* jsonParts(value: unknown, depth = 0): Generator<string> {
  if (depth > 48) throw Error('JSON export nesting limit exceeded')
  if (typeof value === 'string') {
    yield '"'
    for (let at = 0; at < value.length; at += 8192)
      yield JSON.stringify(value.slice(at, at + 8192)).slice(1, -1)
    yield '"'
  } else if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value))
      throw Error('Invalid JSON export number')
    yield JSON.stringify(value)
  } else if (Array.isArray(value)) {
    yield '['
    for (let index = 0; index < value.length; index++) {
      if (index) yield ','
      yield* jsonParts(value[index] === undefined ? null : value[index], depth + 1)
    }
    yield ']'
  } else if (
    value &&
    typeof value === 'object' &&
    Object.getPrototypeOf(value) === Object.prototype
  ) {
    yield '{'
    let count = 0
    for (const [key, item] of Object.entries(value)) {
      if (item === undefined) continue
      if (count++) yield ','
      yield* jsonParts(key, depth + 1)
      yield ':'
      yield* jsonParts(item, depth + 1)
    }
    yield '}'
  } else throw Error('Invalid JSON export value')
}
class ExportCancelled extends Error {}
export class ProjectExport {
  private static active?: string
  private readonly projects: ProjectManager
  private readonly tasks = new Map<string, ProjectExportTask>()
  onUpdate?: (task: ProjectExportTask) => void
  constructor(projects: ProjectManager) {
    this.projects = projects
  }
  start(owner: number, kind: ProjectExportKind, destination: string): ProjectExportTask {
    if (ProjectExport.active) throw Error('Only one export task may be active')
    if (!Number.isSafeInteger(owner) || !['snapshot', 'annotations', 'cache'].includes(kind))
      throw Error('Invalid project export request')
    if (
      typeof destination !== 'string' ||
      !isAbsolute(destination) ||
      destination.length > 4096 ||
      destination.includes('\0')
    )
      throw Error('Invalid export destination')
    const handle = this.projects.get(owner)
    if (!handle) throw Error('No project open')
    const task: ProjectExportTask = {
      id: randomUUID(),
      owner,
      kind,
      state: 'running',
      startedAt: new Date().toISOString(),
      warnings: [],
      cancelRequested: false
    }
    while (this.tasks.size >= 64) this.tasks.delete(this.tasks.keys().next().value!)
    this.tasks.set(task.id, task)
    ProjectExport.active = task.id
    const initial = structuredClone(task)
    queueMicrotask(() => void this.run(task, resolve(destination), handle))
    this.emit(task)
    return initial
  }
  get(owner: number, id: string): ProjectExportTask {
    const task = this.tasks.get(id)
    if (!task || task.owner !== owner) throw Error('Unknown export task for this owner')
    return structuredClone(task)
  }
  cancel(owner: number, id: string): ProjectExportTask {
    this.get(owner, id)
    const task = this.tasks.get(id)!
    if (task.state === 'running') {
      task.cancelRequested = true
      this.emit(task)
    }
    return structuredClone(task)
  }
  close(owner: number): void {
    for (const task of this.tasks.values())
      if (task.owner === owner && task.state === 'running') this.cancel(owner, task.id)
  }
  private emit(task: ProjectExportTask): void {
    try {
      this.onUpdate?.(structuredClone(task))
    } catch {
      /* UI observers cannot interrupt cleanup. */
    }
  }
  private check(task: ProjectExportTask, projectId: string, verifyProject = true): void {
    if (task.cancelRequested)
      throw new ExportCancelled('Export cancelled; temporary output removed')
    if (verifyProject && this.projects.get(task.owner)?.document.id !== projectId)
      throw new ExportCancelled('Project closed or replaced before publication')
  }
  private async protect(destination: string, handle: ProjectHandle): Promise<void> {
    const protectedPaths = [
      handle.path,
      ...handle.document.binaries.map((binary) => binary.originalPath),
      handle.resolvedBinaryPath
    ].filter((path): path is string => !!path)
    const parent = await realpath(dirname(destination))
    const normalized = join(parent, basename(destination))
    for (const path of protectedPaths) {
      if (resolve(path) === resolve(destination))
        throw Error('Cannot overwrite the project or original binary')
      try {
        if ((await realpath(path)) === normalized)
          throw Error('Cannot overwrite the project or original binary')
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    }
    // Refuse symlinks and existing files. The final hard-link publication also enforces
    // no replacement atomically, avoiding a rename-overwrite race with another writer.
    try {
      await lstat(destination)
      throw Error('Export destination already exists')
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
  }
  private async run(
    task: ProjectExportTask,
    destination: string,
    handle: ProjectHandle
  ): Promise<void> {
    let temporaryDirectory: string | undefined
    let outcome: ProjectExportTask['state'] = 'failed'
    try {
      this.check(task, handle.document.id)
      await this.protect(destination, handle)
      this.check(task, handle.document.id)
      temporaryDirectory = await mkdtemp(join(dirname(destination), '.binary-studio-export-'))
      const temporary = join(temporaryDirectory, 'output')
      if (task.kind === 'snapshot') {
        if (!handle.path) throw Error('Save the project before exporting a saved snapshot')
        task.warnings.push(
          'Exports the explicit saved version; unsaved changes and external binary files are not included'
        )
        await this.projects.backup(task.owner, temporary)
        this.check(task, handle.document.id)
        // A raw SQLite backup also includes recovery_document. Remove recoverable
        // unsaved data from the private copy so an exported saved snapshot is exact.
        const copy = await ProjectDatabase.open(temporary)
        let saved: unknown
        try {
          saved = await copy.load()
        } finally {
          await copy.close()
        }
        if (!saved) throw Error('Saved project snapshot is empty')
        const cleanPath = join(temporaryDirectory, 'saved-version.bstudio')
        const clean = await ProjectDatabase.open(cleanPath, { create: true })
        try {
          await clean.save(saved)
        } finally {
          await clean.close()
        }
        await rm(temporary, { force: true })
        await rename(cleanPath, temporary)
      } else {
        const data =
          task.kind === 'annotations' ? handle.document.annotations : handle.document.runs
        const payload = {
          format: 'Binary Studio',
          projectId: handle.document.id,
          kind: task.kind,
          data
        }
        const output = await open(temporary, 'wx', 0o600)
        try {
          let pending: string[] = [],
            size = 0,
            totalBytes = 0
          const flush = async (): Promise<void> => {
            if (!size) return
            this.check(task, handle.document.id, false)
            const chunk = Buffer.from(pending.join(''))
            totalBytes += chunk.length
            if (totalBytes > MAX_JSON) throw Error('JSON export exceeds 128 MiB limit')
            let written = 0
            while (written < chunk.length) {
              const result = await output.write(chunk, written, chunk.length - written)
              if (!result.bytesWritten) throw Error('Export write made no progress')
              written += result.bytesWritten
            }
            pending = []
            size = 0
          }
          for (const part of jsonParts(payload)) {
            pending.push(part)
            size += part.length
            if (size >= 65536) await flush()
          }
          await flush()
          await output.sync()
        } finally {
          await output.close()
        }
      }
      this.check(task, handle.document.id)
      const current = this.projects.get(task.owner)
      if (!current) throw new ExportCancelled('Project closed before publication')
      await this.protect(destination, current)
      const info = await stat(temporary)
      if (!info.isFile()) throw Error('Invalid private export output')
      this.check(task, handle.document.id)
      // Both paths are adjacent on one filesystem. link() publishes the complete file
      // atomically with exclusive destination semantics; rm() removes the private name.
      await link(temporary, destination)
      task.path = destination
      task.bytes = info.size
      outcome = 'completed'
    } catch (error) {
      outcome = error instanceof ExportCancelled ? 'cancelled' : 'failed'
      task.error = (error instanceof Error ? error.message : String(error)).slice(0, 2048)
    } finally {
      if (temporaryDirectory)
        try {
          await rm(temporaryDirectory, { recursive: true, force: true })
        } catch (error) {
          task.warnings.push(`Temporary cleanup failed: ${String(error).slice(0, 512)}`)
        }
      task.state = outcome
      task.finishedAt = new Date().toISOString()
      if (ProjectExport.active === task.id) ProjectExport.active = undefined
      this.emit(task)
    }
  }
}
