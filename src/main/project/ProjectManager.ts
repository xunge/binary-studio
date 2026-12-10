import { AnnotationService } from './AnnotationService.ts'
import { randomUUID } from 'node:crypto'
import { dirname, relative, resolve } from 'node:path'
import { stat, readFile, writeFile, mkdir, readdir, rm } from 'node:fs/promises'
import type {
  ProjectDocument,
  ProjectHandle,
  ProjectAnnotation,
  ProjectCacheFilter,
  ProjectRun
} from '../../shared/project.ts'
import type { JsonValue, BinaryFunction } from '../../shared/types/index.ts'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { parseProjectDocument, workspaceSchema } from '../../shared/project-schema.ts'
import { binaryIdentities } from '../analysis/BinaryIdentity.ts'
import { ProjectDatabase } from './ProjectDatabase.ts'
interface Session {
  closing?: boolean
  draftPath?: string
  saving?: boolean
  revision?: number
  handle: ProjectHandle
  db?: ProjectDatabase
  timer?: ReturnType<typeof setTimeout>
}
export class ProjectManager {
  private sessions = new Map<number, Session>()
  private opening = new Set<number>()
  private epochs = new Map<number, number>()
  epoch(owner: number): number {
    return this.epochs.get(owner) ?? 0
  }
  private observed = new Map<number, Map<string, ProjectRun>>()
  private binaries = new Map<number, ProjectDocument['binaries']>()
  private recent: string[] = []
  private readonly engineManager?: EngineManager
  private readonly userData?: string
  constructor(engineManager?: EngineManager, userData?: string) {
    this.engineManager = engineManager
    this.userData = userData
  }
  get(owner: number): ProjectHandle | null {
    const s = this.sessions.get(owner)
    return s ? structuredClone(s.handle) : null
  }
  async create(owner: number, name: string): Promise<ProjectHandle> {
    if (this.sessions.has(owner)) throw Error('Close the current project first')
    const now = new Date().toISOString()
    const document: ProjectDocument = {
      format: 'Binary Studio',
      schemaVersion: 1,
      id: randomUUID(),
      name: name.trim() || 'Untitled',
      createdAt: now,
      updatedAt: now,
      binaries: [],
      runs: [],
      annotations: [],
      comparisons: [],
      workspace: {},
      migrationIds: []
    }
    this.sessions.set(owner, {
      handle: {
        path: '',
        state: 'Dirty',
        document,
        recoveryAvailable: false,
        binaryStatus: 'unchecked',
        readOnly: false
      }
    })
    this.mergeObserved(owner)
    if (this.userData) {
      const directory = resolve(this.userData, 'project-recovery')
      await mkdir(directory, { recursive: true })
      if ((await readdir(directory)).filter((name) => name.endsWith('.bstudio')).length >= 8) {
        this.sessions.delete(owner)
        throw Error('Draft recovery budget reached; recover or remove an existing draft first')
      }
      const s = this.require(owner)
      s.draftPath = resolve(directory, `${document.id}.bstudio`)
      s.db = await ProjectDatabase.open(s.draftPath, { create: true })
      await s.db.save(JSON.parse(JSON.stringify(document)))
      this.schedule(s)
    }
    return this.get(owner)!
  }
  async open(owner: number, path: string, readOnly = false): Promise<ProjectHandle> {
    if (this.opening.has(owner)) throw Error('Project is already opening')
    if (this.sessions.has(owner)) throw Error('Close the current project first')
    this.opening.add(owner)
    let db: ProjectDatabase
    try {
      db = await ProjectDatabase.open(resolve(path), { readOnly })
    } catch (error) {
      this.opening.delete(owner)
      throw error
    }
    try {
      const document = parseProjectDocument(await db.load())
      const handle: ProjectHandle = {
        path: resolve(path),
        state: readOnly ? 'ReadOnly' : 'Ready',
        document,
        recoveryAvailable: !!(await db.recovery()),
        binaryStatus: 'unchecked',
        readOnly
      }
      const draftPath =
        this.userData &&
        resolve(path) === resolve(this.userData, 'project-recovery', `${document.id}.bstudio`)
          ? resolve(path)
          : undefined
      if (draftPath && !readOnly) handle.path = ''
      this.sessions.set(owner, { db, handle, draftPath })
      await this.checkBinary(owner)
      await this.remember(path)
      return this.get(owner)!
    } catch (error) {
      await db.close()
      this.sessions.delete(owner)
      throw error
    } finally {
      this.opening.delete(owner)
    }
  }
  async checkBinary(owner: number): Promise<void> {
    const h = this.require(owner).handle
    const binary = h.document.binaries[0]
    if (!binary) return
    const paths = [
      binary.originalPath,
      ...(binary.relativePath ? [resolve(dirname(h.path), binary.relativePath)] : [])
    ]
    h.binaryStatus = 'missing'
    for (const path of [...new Set(paths)]) {
      try {
        const info = await stat(path)
        if (!info.isFile()) continue
        const identity = await binaryIdentities.capture(path)
        if (identity.binarySha256 === binary.sha256 && identity.size === binary.size) {
          h.binaryStatus = 'verified'
          h.resolvedBinaryPath = identity.path
          return
        }
        h.binaryStatus = 'changed'
      } catch {
        /* Missing external references stay offline. */
      }
    }
  }
  async relocate(owner: number, path: string): Promise<ProjectHandle> {
    const s = this.require(owner)
    this.writable(s)
    const binary = s.handle.document.binaries[0]
    if (!binary) throw Error('Project has no binary')
    const actual = await binaryIdentities.capture(path)
    if (actual.binarySha256 !== binary.sha256 || actual.size !== binary.size)
      throw Error('Binary SHA256 or size mismatch; import as an independent binary')
    binary.originalPath = actual.path
    binary.info.path = actual.path
    s.handle.binaryStatus = 'verified'
    s.handle.resolvedBinaryPath = actual.path
    this.dirty(s)
    return this.get(owner)!
  }
  async update(
    owner: number,
    workspace: Record<string, JsonValue>,
    annotations?: ProjectAnnotation[]
  ): Promise<ProjectHandle> {
    const s = this.require(owner)
    this.writable(s)
    this.mergeObserved(owner)
    const candidate = structuredClone(s.handle.document)
    candidate.workspace = workspaceSchema.parse(workspace)
    if (annotations) candidate.annotations = new AnnotationService().replace(candidate, annotations)
    if (Array.isArray(workspace.comparisons)) candidate.comparisons = workspace.comparisons
    parseProjectDocument(candidate)
    s.handle.document = candidate
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  async save(owner: number, path?: string): Promise<ProjectHandle> {
    const s = this.require(owner)
    if (s.closing) throw Error('Project is closing')
    if (s.handle.readOnly && (!path || resolve(path) === s.handle.path))
      throw Error('Project is read-only; choose Save As')
    if (s.saving) throw Error('Project save is already in progress')
    this.mergeObserved(owner)
    const savedRevision = s.revision ?? 0
    const target = path ? resolve(path) : s.handle.path
    if (!target) throw Error('Choose a project destination')
    if (s.draftPath && target === s.draftPath)
      throw Error('Choose a destination outside private recovery storage')
    if (!target.toLowerCase().endsWith('.bstudio'))
      throw Error('Project extension must be .bstudio')
    if (s.handle.document.binaries.some((binary) => resolve(binary.originalPath) === target))
      throw Error('Cannot overwrite the original binary')
    clearTimeout(s.timer)
    s.handle.state = 'Saving'
    s.saving = true
    let next: ProjectDatabase | undefined
    try {
      for (const source of [
        s.handle.path,
        ...s.handle.document.binaries.map((binary) => binary.originalPath)
      ].filter(Boolean)) {
        if (source === target) continue
        try {
          const [left, right] = await Promise.all([stat(source), stat(target)])
          if (left.dev === right.dev && left.ino === right.ino)
            throw Error('Cannot overwrite the project or binary through a filesystem alias')
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
        }
      }
      const document = JSON.parse(JSON.stringify(s.handle.document)) as ProjectDocument
      document.updatedAt = new Date().toISOString()
      for (const binary of document.binaries)
        binary.relativePath = relative(dirname(target), binary.originalPath)
      parseProjectDocument(document)
      if (target === s.handle.path && s.db) await s.db.save(document)
      else {
        next = await ProjectDatabase.open(target, { create: true })
        await next.save(document)
      }
      if (next) {
        await s.db?.close()
        if (s.draftPath) {
          if (!s.handle.readOnly) {
            await rm(s.draftPath, { force: true })
            this.recent = this.recent.filter((path) => path !== s.draftPath)
          }
          s.draftPath = undefined
        }
        s.db = next
      }
      const modified = (s.revision ?? 0) !== savedRevision
      s.handle = {
        ...s.handle,
        path: target,
        document: modified ? s.handle.document : document,
        state: modified ? 'Dirty' : 'Ready',
        readOnly: false,
        recoveryAvailable: false
      }
      if (modified) this.schedule(s)
      await this.remember(target)
      return this.get(owner)!
    } catch (error) {
      if (next && next !== s.db) await next.close()
      s.handle.state = 'Dirty'
      throw error
    } finally {
      s.saving = false
    }
  }
  async backup(owner: number, path: string): Promise<void> {
    const s = this.require(owner)
    if (!s.db) throw Error('Save the project before exporting a database snapshot')
    await s.db.backup(path)
  }
  async recover(owner: number): Promise<ProjectHandle> {
    const s = this.require(owner)
    this.writable(s)
    const value = await s.db?.recovery()
    if (!value) throw Error('No recovery snapshot')
    const document = parseProjectDocument(value)
    if (document.id !== s.handle.document.id) throw Error('Recovery project identity mismatch')
    s.handle.document = document
    s.handle.state = 'Dirty'
    s.handle.recoveryAvailable = false
    return this.get(owner)!
  }
  async read(owner: number, runId: string, method: string, args: JsonValue[]): Promise<JsonValue> {
    const h = this.require(owner).handle
    const run = h.document.runs.find((row) => row.id === runId)
    if (!run) throw Error('Unknown analysis run')
    if (method === 'getFunctions') return JSON.parse(JSON.stringify(run.functions))
    if (method === 'getBinaryInfo') {
      const binary = h.document.binaries.find((row) => row.id === run.binaryId)
      return JSON.parse(JSON.stringify(binary!.info))
    }
    if (method === 'getAnalysisProvenance') return JSON.parse(JSON.stringify(run.provenance))
    const key = JSON.stringify(args)
    const entry = run.cache.findLast(
      (row) => row.method === method && JSON.stringify(row.args) === key
    )
    if (entry && ['invalid', 'failed', 'unsupported'].includes(entry.status))
      throw Error(`${entry.status}: ${entry.warnings.join('; ')}`)
    if (!entry || entry.value === undefined)
      throw Error('Not Cached — resume live analysis to query this result')
    return structuredClone(entry.value)
  }
  async search(
    owner: number,
    text: string
  ): Promise<Array<{ kind: string; id: string; text: string }>> {
    if (text.length > 1024) throw Error('Search limit exceeded')
    const s = this.require(owner)
    if (!s.db) return []
    return s.db.search(text)
  }
  async clearCache(
    owner: number,
    engine?: string,
    filter: ProjectCacheFilter = {}
  ): Promise<ProjectHandle> {
    const s = this.require(owner)
    this.writable(s)
    const clear = (runs: ProjectRun[]): void => {
      const selected = runs.filter((run) => !engine || run.provenance.engineId === engine)
      const matches = (entry: ProjectRun['cache'][number]): boolean =>
        (!filter.methods?.length || filter.methods.includes(entry.method)) &&
        (!filter.before || entry.createdAt < filter.before)
      for (const run of selected)
        run.cache = run.cache.filter((entry) => !matches(entry) || filter.budgetBytes !== undefined)
      if (filter.budgetBytes !== undefined) {
        const entries = selected
          .flatMap((run) =>
            run.cache
              .filter(matches)
              .map((entry) => ({ run, entry, bytes: Buffer.byteLength(JSON.stringify(entry)) }))
          )
          .sort((a, b) => a.entry.createdAt.localeCompare(b.entry.createdAt))
        let total = entries.reduce((sum, item) => sum + item.bytes, 0)
        for (const item of entries) {
          if (total <= filter.budgetBytes) break
          item.run.cache = item.run.cache.filter((entry) => entry.id !== item.entry.id)
          total -= item.bytes
        }
      }
    }
    clear(s.handle.document.runs)
    clear([...(this.observed.get(owner)?.values() ?? [])])
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  async close(owner: number, discard = false): Promise<void> {
    const s = this.sessions.get(owner)
    if (!s) return
    if (s.saving) throw Error('Project save is in progress; wait before closing')
    if (s.closing) throw Error('Project is already closing')
    s.closing = true
    try {
      clearTimeout(s.timer)
      if (discard && s.db && !s.handle.readOnly) {
        const saved = await s.db.load()
        if (saved) await s.db.save(saved)
      }
      if (!discard && s.db && s.handle.state === 'Dirty' && !s.handle.readOnly)
        await s.db.autosave(JSON.parse(JSON.stringify(s.handle.document)))
      await s.db?.close()
      if (discard && s.draftPath && !s.handle.readOnly) await rm(s.draftPath, { force: true })
      this.sessions.delete(owner)
      this.epochs.set(owner, this.epoch(owner) + 1)
      this.observed.delete(owner)
      this.binaries.delete(owner)
    } catch (error) {
      s.closing = false
      throw error
    }
  }

  releaseAnalysis(owner: number): void {
    this.epochs.set(owner, this.epoch(owner) + 1)
    this.observed.delete(owner)
    this.binaries.delete(owner)
  }
  database(owner: number): ProjectDatabase {
    const session = this.require(owner)
    if (session.closing || session.saving) throw Error('Project is saving or closing')
    if (!session.db) throw Error('Save the project before managing database resources')
    return session.db
  }
  /** A destroyed owner cannot retry Close. Drain any in-flight Save As before disposal. */
  async release(owner: number): Promise<void> {
    const session = this.sessions.get(owner)
    if (!session) return
    while (this.sessions.get(owner) === session && (session.saving || session.closing))
      await new Promise<void>((resolve) => setTimeout(resolve, 10))
    if (this.sessions.get(owner) === session) await this.close(owner)
  }
  async closeAll(): Promise<void> {
    await Promise.all([...this.sessions.keys()].map((owner) => this.release(owner)))
  }
  async recentProjects(): Promise<string[]> {
    if (this.userData && !this.recent.length) {
      try {
        const data: unknown = JSON.parse(
          await readFile(resolve(this.userData, 'recent-projects.json'), 'utf8')
        )
        if (Array.isArray(data))
          this.recent = data
            .filter((value): value is string => typeof value === 'string' && value.length < 4096)
            .slice(0, 12)
      } catch {
        /* First launch. */
      }
    }
    let drafts: string[] = []
    if (this.userData) {
      try {
        drafts = (await readdir(resolve(this.userData, 'project-recovery')))
          .filter((name) => name.endsWith('.bstudio'))
          .slice(0, 8)
          .map((name) => resolve(this.userData!, 'project-recovery', name))
      } catch {
        /* No drafts yet. */
      }
    }
    return [...new Set([...drafts, ...this.recent])]
  }
  async observe(
    owner: number,
    sid: string,
    method: string,
    args: unknown[],
    value: unknown,
    expectedEpoch?: number
  ): Promise<void> {
    if (expectedEpoch !== undefined && expectedEpoch !== this.epoch(owner)) return
    if (!this.engineManager || !/^get[A-Z]|^decompileFunction$/.test(method)) return
    try {
      const session = this.engineManager.getSession(sid)
      const identity = this.engineManager.getIdentity(sid)
      const provenance = await this.engineManager.getProvenance(sid)
      if (expectedEpoch !== undefined && expectedEpoch !== this.epoch(owner)) return
      let binaries = this.binaries.get(owner)
      if (!binaries) {
        binaries = []
        this.binaries.set(owner, binaries)
      }
      let binary = binaries.find((row) => row.sha256 === identity.binarySha256)
      if (!binary) {
        const existing = this.sessions
          .get(owner)
          ?.handle.document.binaries.find((row) => row.sha256 === identity.binarySha256)
        const info = await this.engineManager.backend(sid).getBinaryInfo(sid)
        binary = existing ?? {
          id: randomUUID(),
          sha256: identity.binarySha256,
          size: identity.size,
          originalPath: identity.path,
          info,
          importedAt: new Date().toISOString()
        }
        binaries.push(binary)
      }
      const key = JSON.stringify([sid, session.analysisRevision, provenance.analysisConfigHash])
      let runs = this.observed.get(owner)
      if (!runs) {
        runs = new Map()
        this.observed.set(owner, runs)
      }
      let run = runs.get(key)
      if (!run) {
        const id = randomUUID()
        run = {
          id,
          binaryId: binary.id,
          provenance: { ...provenance, sessionId: id },
          functions: [],
          cache: [],
          createdAt: new Date().toISOString(),
          nativeState: 'Reanalysis Required'
        }
        runs.set(key, run)
      }
      if (method === 'getFunctions' && Array.isArray(value))
        run.functions = value as BinaryFunction[]
      const encoded = JSON.stringify(value)
      if (!encoded || encoded.length > 8 * 1024 * 1024) return
      const normalized: JsonValue[] = JSON.parse(JSON.stringify(args))
      const external = value && typeof value === 'object' ? value : undefined
      const unsupported = external && 'status' in external && external.status === 'unsupported'
      const partial = external && 'status' in external && external.status === 'partial'
      const entry = {
        id: randomUUID(),
        method,
        args: normalized,
        value: JSON.parse(encoded) as JsonValue,
        status: unsupported
          ? ('unsupported' as const)
          : partial
            ? ('partial' as const)
            : ('saved' as const),
        warnings: provenance.warnings,
        createdAt: new Date().toISOString()
      }
      const index = run.cache.findIndex(
        (row) => row.method === method && JSON.stringify(row.args) === JSON.stringify(normalized)
      )
      if (index >= 0) run.cache[index] = entry
      else run.cache.push(entry)
      if (run.cache.length > 512) run.cache.shift()
      // Bounded observed snapshots never evict annotations or mutate persisted historical runs.
      while (JSON.stringify([...runs.values()]).length > 32 * 1024 * 1024) {
        const oldest = [...runs.values()].find((row) => row.cache.length > 0)
        if (!oldest) break
        oldest.cache.shift()
        const warning = 'Observed cache budget reached; older results are Not Cached'
        if (!oldest.provenance.warnings.includes(warning)) oldest.provenance.warnings.push(warning)
      }
      if (runs.size > 16) runs.delete(runs.keys().next().value!)
      const s = this.sessions.get(owner)
      if (s && !s.handle.readOnly) {
        this.mergeObserved(owner)
        this.dirty(s)
        this.schedule(s)
      }
    } catch {
      /* Observation must never break a real analysis request. */
    }
  }
  async observeFailure(
    owner: number,
    sid: string,
    method: string,
    args: unknown[],
    error: unknown,
    expectedEpoch?: number
  ): Promise<void> {
    if (expectedEpoch !== undefined && expectedEpoch !== this.epoch(owner)) return
    if (!/^get[A-Z]|^decompileFunction$/.test(method)) return
    const message = String(error).slice(0, 4096)
    const runs = [...(this.observed.get(owner)?.entries() ?? [])].filter(([key]) => {
      try {
        return JSON.parse(key)[0] === sid
      } catch {
        return false
      }
    })
    const run = runs.at(-1)?.[1]
    if (!run) return
    run.cache.push({
      id: randomUUID(),
      method,
      args: JSON.parse(JSON.stringify(args)),
      status: /unsupported|not available|not supported/i.test(message) ? 'unsupported' : 'failed',
      warnings: [message],
      createdAt: new Date().toISOString()
    })
    if (run.cache.length > 512) run.cache.shift()
    const session = this.sessions.get(owner)
    if (session && !session.handle.readOnly) {
      this.mergeObserved(owner)
      this.dirty(session)
      this.schedule(session)
    }
  }
  private mergeObserved(owner: number): void {
    const h = this.sessions.get(owner)?.handle
    if (!h || h.readOnly) return
    for (const binary of this.binaries.get(owner) ?? [])
      if (!h.document.binaries.some((row) => row.id === binary.id))
        h.document.binaries.push(structuredClone(binary))
    for (const run of this.observed.get(owner)?.values() ?? []) {
      const index = h.document.runs.findIndex((row) => row.id === run.id)
      if (index >= 0) h.document.runs[index] = structuredClone(run)
      else h.document.runs.push(structuredClone(run))
    }
  }
  private dirty(s: Session): void {
    s.revision = (s.revision ?? 0) + 1
    s.handle.state = 'Dirty'
    s.handle.document.updatedAt = new Date().toISOString()
  }
  private schedule(s: Session): void {
    clearTimeout(s.timer)
    if (!s.db || s.handle.readOnly) return
    s.timer = setTimeout(() => {
      void s.db?.autosave(JSON.parse(JSON.stringify(s.handle.document))).catch(() => {
        s.handle.recoveryAvailable = true
      })
    }, 3000)
    s.timer.unref()
  }
  private require(owner: number): Session {
    const s = this.sessions.get(owner)
    if (!s) throw Error('No project open')
    return s
  }
  private writable(s: Session): void {
    if (s.closing) throw Error('Project is closing')
    if (s.handle.readOnly) throw Error('Project is read-only')
  }
  private async remember(path: string): Promise<void> {
    this.recent = [resolve(path), ...this.recent.filter((row) => row !== resolve(path))].slice(
      0,
      12
    )
    if (this.userData) {
      await mkdir(this.userData, { recursive: true })
      await writeFile(resolve(this.userData, 'recent-projects.json'), JSON.stringify(this.recent), {
        mode: 0o600
      })
    }
  }
}
