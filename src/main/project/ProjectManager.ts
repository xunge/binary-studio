import type {
  WorkspaceState,
  BinaryWorkspaceState,
  ProjectNote,
  RemoveImpact
} from '../../shared/workspace.ts'
import { AnnotationService } from './AnnotationService.ts'
import { randomUUID } from 'node:crypto'
import { dirname, relative, resolve } from 'node:path'
import { stat, readFile, writeFile, mkdir, readdir, rm } from 'node:fs/promises'
import type {
  ProjectDocument,
  ProjectBinary,
  ProjectHandle,
  ProjectAnnotation,
  ProjectCacheFilter,
  ProjectRun
} from '../../shared/project.ts'
import type { JsonValue, BinaryFunction } from '../../shared/types/index.ts'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { parseProjectDocument, workspaceSchema } from '../../shared/project-schema.ts'
import { binaryIdentities, type BinaryIdentity } from '../analysis/BinaryIdentity.ts'
import { inspectProjectBinary } from './BinaryMetadata.ts'
import { ProjectDatabase } from './ProjectDatabase.ts'
interface Session {
  closing?: boolean
  draftPath?: string
  saving?: boolean
  revision?: number
  recoveryRevision?: number
  recoveryWrite?: Promise<void>
  importing?: boolean
  removing?: Set<string>
  removed?: Set<string>
  removals?: Map<string, { impact: RemoveImpact; signature: string }>
  handle: ProjectHandle
  db?: ProjectDatabase
  timer?: ReturnType<typeof setTimeout>
}

export type BeforeRemoveBinary = (
  owner: number,
  projectId: string,
  binaryId: string
) => void | Promise<void>

function fields(value: JsonValue | undefined): Record<string, JsonValue> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined
}

function comparisonId(value: JsonValue | undefined): string | undefined {
  const id = fields(fields(value)?.job)?.id
  return typeof id === 'string' && id.length > 0 && id.length <= 256 ? id : undefined
}

function comparisonHashes(value: JsonValue | undefined): string[] {
  const tasks = fields(fields(value)?.job)?.tasks
  if (!Array.isArray(tasks)) return []
  return tasks.flatMap((task) => {
    const hash = fields(fields(fields(task)?.result)?.provenance)?.binarySha256
    return typeof hash === 'string' ? [hash] : []
  })
}

function legacyComparisonOwnedBy(value: JsonValue, binary: ProjectBinary): boolean {
  const hashes = comparisonHashes(value)
  return (
    !fields(value)?.sourceBinaryId &&
    !!comparisonId(value) &&
    hashes.length > 0 &&
    hashes.every((hash) => hash === binary.sha256)
  )
}

function comparisonOwnedBy(value: JsonValue | undefined, binary: ProjectBinary): boolean {
  const row = fields(value)
  return (
    row?.sourceBinaryId === binary.id &&
    row.binarySha256 === binary.sha256 &&
    !!comparisonId(row) &&
    comparisonHashes(row).every((hash) => hash === binary.sha256)
  )
}

function referencesBinary(value: JsonValue, binaryId: string, runIds: Set<string>): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  return (
    ['binaryId', 'sourceBinaryId', 'leftBinaryId', 'rightBinaryId'].some(
      (key) => value[key] === binaryId
    ) ||
    ['runId', 'sourceRunId', 'leftRunId', 'rightRunId'].some((key) =>
      runIds.has(String(value[key]))
    )
  )
}

function omitComparisons(
  view: Record<string, JsonValue>,
  matches: (value: JsonValue) => boolean
): void {
  if (view.comparison && matches(view.comparison)) delete view.comparison
  if (Array.isArray(view.comparisons))
    view.comparisons = view.comparisons.filter((row) => !matches(row))
}

class BinaryUnavailable extends Error {}

export class ProjectManager {
  private observationBindings = new Map<
    string,
    { projectId: string; binaryId: string; epoch: number }
  >()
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
    return s ? structuredClone({ ...s.handle, projectEpoch: this.epoch(owner) }) : null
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
      if (document.schemaVersion === 1 && document.binaries.length <= 1)
        await this.checkBinary(owner)
      else
        handle.binaryStates = Object.fromEntries(
          document.binaries.map((b) => [b.id, { binaryId: b.id, status: 'unchecked' as const }])
        )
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
  workspaceReadEpoch(owner: number, projectId: string): number {
    this.workspaceProject(owner, projectId, false)
    return this.epoch(owner)
  }
  workspacePickerEpoch(owner: number, projectId: string, binaryId?: string): number {
    const s = this.workspaceProject(owner, projectId)
    if (binaryId) this.workspaceBinary(s, binaryId)
    return this.epoch(owner)
  }
  validateWorkspaceBinding(
    owner: number,
    binding: { projectId: string; projectEpoch: number; binaryId: string; binarySha256: string }
  ): void {
    const s = this.workspaceProject(owner, binding.projectId, false)
    const binary = this.workspaceBinary(s, binding.binaryId)
    if (this.epoch(owner) !== binding.projectEpoch || binary.sha256 !== binding.binarySha256)
      throw Error('Stale or foreign binary context')
  }
  projectSearchBinding(
    owner: number,
    projectId: string,
    requested?: string[]
  ): {
    epoch: number
    binaryIds: string[]
    database?: ProjectDatabase
  } {
    const s = this.workspaceProject(owner, projectId, false)
    if (s.saving) throw Error('Project save is in progress')
    const binaryIds =
      requested ??
      s.handle.document.binaries.filter((row) => !s.removing?.has(row.id)).map((row) => row.id)
    for (const id of binaryIds) this.workspaceBinary(s, id)
    return { epoch: this.epoch(owner), binaryIds, database: s.db }
  }
  private workspaceProject(owner: number, projectId: string, write = true): Session {
    const s = this.require(owner)
    if (s.handle.document.id !== projectId) throw Error('Project does not belong to this owner')
    if (write) {
      this.writable(s)
      if (s.saving) throw Error('Project save is in progress')
    } else if (s.closing) throw Error('Project is closing')
    return s
  }
  private workspaceBinary(s: Session, binaryId: string): ProjectBinary {
    if (s.removing?.has(binaryId)) throw Error('Project binary is being removed')
    const binary = s.handle.document.binaries.find((row) => row.id === binaryId)
    if (!binary) throw Error('Unknown project binary')
    return binary
  }
  private multiDocument(document: ProjectDocument): ProjectDocument {
    const copy = structuredClone(document)
    if (copy.schemaVersion === 1) {
      copy.schemaVersion = 2
      for (const binary of copy.binaries) binary.originalFilename ??= binary.info.name
      const legacy = copy.binaries.length === 1 ? copy.binaries[0] : undefined
      copy.tabs = {
        version: 1,
        tabs: legacy ? [{ binaryId: legacy.id, pinned: false }] : [],
        activeBinaryId: legacy?.id ?? null,
        mru: legacy ? [legacy.id] : [],
        closed: []
      }
      copy.binaryWorkspaces = legacy
        ? [{ binaryId: legacy.id, view: structuredClone(copy.workspace) }]
        : []
      if (legacy) {
        const bind = (value: JsonValue): JsonValue => {
          const row = fields(value)
          if (!row || !legacyComparisonOwnedBy(row, legacy)) return value
          return { ...row, sourceBinaryId: legacy.id, binarySha256: legacy.sha256 }
        }
        copy.comparisons = copy.comparisons.map(bind)
        const { view } = copy.binaryWorkspaces[0]
        if (view.comparison) view.comparison = bind(view.comparison)
        delete view.comparisons
        if (copy.workspace.comparison) copy.workspace.comparison = bind(copy.workspace.comparison)
        if (Array.isArray(copy.workspace.comparisons))
          copy.workspace.comparisons = copy.workspace.comparisons.map(bind)
      }
      copy.notes = []
    }
    return copy
  }
  async addBinaryRecord(
    owner: number,
    projectId: string,
    record: ProjectBinary
  ): Promise<ProjectHandle> {
    const s = this.workspaceProject(owner, projectId),
      epoch = this.epoch(owner)
    const actual = await binaryIdentities.capture(record.originalPath)
    return this.commitImports(owner, projectId, s, epoch, [{ record, identity: actual }])
  }
  async addBinaries(owner: number, projectId: string, paths: string[]): Promise<ProjectHandle> {
    const s = this.workspaceProject(owner, projectId)
    if (!paths.length) return this.get(owner)!
    if (paths.length > 32) throw Error('Select at most 32 binaries')
    if (s.importing) throw Error('Binary import is already in progress')
    s.importing = true
    const epoch = this.epoch(owner)
    try {
      const imports: { record: ProjectBinary; identity: BinaryIdentity }[] = []
      for (const path of new Set(paths.map((path) => resolve(path)))) {
        if (this.epoch(owner) !== epoch || this.sessions.get(owner) !== s)
          throw Error('Project changed during binary import')
        imports.push(await inspectProjectBinary(path))
      }
      for (const { identity } of imports) await binaryIdentities.verify(identity)
      return this.commitImports(owner, projectId, s, epoch, imports)
    } finally {
      s.importing = false
    }
  }
  private commitImports(
    owner: number,
    projectId: string,
    s: Session,
    epoch: number,
    imports: { record: ProjectBinary; identity: BinaryIdentity }[]
  ): ProjectHandle {
    if (this.epoch(owner) !== epoch || this.workspaceProject(owner, projectId) !== s)
      throw Error('Project changed during binary import')
    const candidate = this.multiDocument(s.handle.document)
    const states = { ...s.handle.binaryStates }
    for (const { record, identity } of imports) {
      if (identity.binarySha256 !== record.sha256 || identity.size !== record.size)
        throw Error('Imported binary identity mismatch')
      if (s.removed?.has(record.id) || s.removing?.has(record.id))
        throw Error('Cannot reuse a removed binary identity')
      const existing = candidate.binaries.find(
        (b) => b.sha256 === record.sha256 && b.size === record.size
      )
      if (existing) {
        if (s.removing?.has(existing.id)) throw Error('Project binary is being removed')
        if (identity.path !== existing.originalPath)
          existing.aliases = [...new Set([...(existing.aliases ?? []), identity.path])]
      } else
        candidate.binaries.push({
          ...structuredClone(record),
          originalFilename: record.originalFilename ?? record.info.name,
          originalPath: identity.path
        })
      const binaryId = existing?.id ?? record.id
      states[binaryId] = { binaryId, status: 'verified', resolvedPath: identity.path }
    }
    s.handle.document = parseProjectDocument(candidate)
    s.handle.binaryStates = states
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  setTabs(owner: number, projectId: string, tabs: WorkspaceState): ProjectHandle {
    const s = this.workspaceProject(owner, projectId),
      document = this.multiDocument(s.handle.document)
    document.tabs = structuredClone(tabs)
    s.handle.document = parseProjectDocument(document)
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  setBinaryWorkspace(
    owner: number,
    projectId: string,
    state: BinaryWorkspaceState,
    annotations?: ProjectAnnotation[]
  ): ProjectHandle {
    const s = this.workspaceProject(owner, projectId)
    const binary = this.workspaceBinary(s, state.binaryId)
    const document = this.multiDocument(s.handle.document)
    const next = structuredClone(state)
    const comparisons = Array.isArray(next.view.comparisons) ? next.view.comparisons : []
    if (comparisonOwnedBy(next.view.comparison, binary)) comparisons.push(next.view.comparison)
    else delete next.view.comparison
    for (const row of comparisons) {
      if (!comparisonOwnedBy(row, binary)) continue
      const existing = document.comparisons.findIndex(
        (saved) => comparisonOwnedBy(saved, binary) && comparisonId(saved) === comparisonId(row)
      )
      if (existing === -1) document.comparisons.push(row)
      else document.comparisons[existing] = row
    }
    delete next.view.comparisons
    document.binaryWorkspaces = [
      ...(document.binaryWorkspaces ?? []).filter((w) => w.binaryId !== state.binaryId),
      next
    ]
    if (annotations) {
      if (annotations.some((a) => a.binaryId !== state.binaryId))
        throw Error('Cross-binary annotation update rejected')
      document.annotations = [
        ...document.annotations.filter((a) => a.binaryId !== state.binaryId),
        ...structuredClone(annotations)
      ]
    }
    s.handle.document = parseProjectDocument(document)
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  setNotes(owner: number, projectId: string, notes: ProjectNote[]): ProjectHandle {
    const s = this.workspaceProject(owner, projectId)
    const document = this.multiDocument(s.handle.document)
    document.notes = structuredClone(notes)
    s.handle.document = parseProjectDocument(document)
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  binaryRuns(owner: number, projectId: string, binaryId: string): ProjectRun[] {
    const s = this.workspaceProject(owner, projectId, false)
    this.workspaceBinary(s, binaryId)
    return structuredClone(s.handle.document.runs.filter((r) => r.binaryId === binaryId))
  }
  renameBinary(
    owner: number,
    projectId: string,
    binaryId: string,
    displayName: string
  ): ProjectHandle {
    const s = this.workspaceProject(owner, projectId)
    this.workspaceBinary(s, binaryId)
    const document = this.multiDocument(s.handle.document)
    document.binaries.find((row) => row.id === binaryId)!.displayName = displayName.trim()
    s.handle.document = parseProjectDocument(document)
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  async relocateBinary(
    owner: number,
    projectId: string,
    binaryId: string,
    path: string
  ): Promise<ProjectHandle> {
    const s = this.workspaceProject(owner, projectId)
    const target = this.workspaceBinary(s, binaryId)
    const epoch = this.epoch(owner)
    const actual = await binaryIdentities.capture(path)
    if (actual.binarySha256 !== target.sha256 || actual.size !== target.size)
      throw Error('Binary SHA256 or size mismatch; import as an independent binary')
    if (this.workspaceProject(owner, projectId) !== s || this.epoch(owner) !== epoch)
      throw Error('Project changed during binary relocation')
    this.workspaceBinary(s, binaryId)
    const document = this.multiDocument(s.handle.document)
    const binary = document.binaries.find((row) => row.id === binaryId)!
    binary.aliases = [...new Set([...(binary.aliases ?? []), binary.originalPath])]
      .filter((alias) => alias !== actual.path)
      .slice(-64)
    binary.originalPath = actual.path
    binary.info.path = actual.path
    delete binary.relativePath
    s.handle.document = parseProjectDocument(document)
    s.handle.binaryStates = {
      ...s.handle.binaryStates,
      [binaryId]: { binaryId, status: 'verified', resolvedPath: actual.path }
    }
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  bindObservation(owner: number, projectId: string, binaryId: string, sid: string): void {
    const s = this.workspaceProject(owner, projectId, false)
    this.workspaceBinary(s, binaryId)
    this.observationBindings.set(`${owner}:${sid}`, {
      projectId,
      binaryId,
      epoch: this.epoch(owner)
    })
  }
  unbindObservation(owner: number, sid: string): void {
    this.observationBindings.delete(`${owner}:${sid}`)
  }
  async checkedBinary(
    owner: number,
    projectId: string,
    binaryId: string
  ): Promise<{ binary: ProjectBinary; path: string }> {
    const s = this.workspaceProject(owner, projectId, false)
    const h = s.handle
    const binary = this.workspaceBinary(s, binaryId)
    const epoch = this.epoch(owner)
    const paths = (row: ProjectBinary): string[] => [
      row.originalPath,
      ...(h.path && row.relativePath ? [resolve(dirname(h.path), row.relativePath)] : []),
      ...(row.aliases ?? [])
    ]
    const locations = paths(binary)
    const current = (): ProjectBinary => {
      if (
        this.epoch(owner) !== epoch ||
        this.workspaceProject(owner, projectId, false).handle !== h
      )
        throw Error('Project changed during verification')
      const row = this.workspaceBinary(s, binaryId)
      if (
        row.sha256 !== binary.sha256 ||
        row.size !== binary.size ||
        JSON.stringify(paths(row)) !== JSON.stringify(locations)
      )
        throw Error('Binary location changed during verification')
      return row
    }
    let changed = false
    for (const path of new Set(locations)) {
      let identity: BinaryIdentity
      try {
        identity = await binaryIdentities.capture(path)
      } catch (error) {
        current()
        if ((error as { code?: string }).code === 'StaleBinary') changed = true
        continue
      }
      const row = current()
      if (identity.binarySha256 !== binary.sha256 || identity.size !== binary.size) {
        changed = true
        continue
      }
      h.binaryStates = {
        ...h.binaryStates,
        [binaryId]: { binaryId, status: 'verified', resolvedPath: identity.path }
      }
      return { binary: structuredClone(row), path: identity.path }
    }
    h.binaryStates = {
      ...h.binaryStates,
      [binaryId]: { binaryId, status: changed ? 'changed' : 'missing' }
    }
    throw new BinaryUnavailable(
      changed ? 'Binary changed; import as a new identity' : 'Binary missing; relocate this binary'
    )
  }
  async checkProjectBinary(
    owner: number,
    projectId: string,
    binaryId: string
  ): Promise<ProjectHandle> {
    try {
      await this.checkedBinary(owner, projectId, binaryId)
    } catch (error) {
      if (!(error instanceof BinaryUnavailable)) throw error
    }
    return this.get(owner)!
  }
  async checkBinary(owner: number): Promise<void> {
    const h = this.require(owner).handle
    if (h.document.binaries.length > 1)
      throw Error('Specify a binary identity for multi-binary verification')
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
    if (s.handle.document.binaries.length > 1)
      throw Error('Specify a binary identity for relocation')
    const binary = s.handle.document.binaries[0]
    if (!binary) throw Error('Project has no binary')
    if (s.handle.document.schemaVersion === 2)
      return this.relocateBinary(owner, s.handle.document.id, binary.id, path)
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
  async flushRecovery(owner: number): Promise<void> {
    const s = this.sessions.get(owner)
    if (!s || s.closing || s.saving || s.removing?.size || s.handle.readOnly) return
    await this.writeRecovery(s)
  }
  private async writeRecovery(s: Session): Promise<void> {
    while (s.recoveryWrite) await s.recoveryWrite
    if (
      !s.db ||
      s.closing ||
      s.saving ||
      s.removing?.size ||
      s.handle.readOnly ||
      s.handle.state !== 'Dirty'
    )
      return
    const revision = s.revision ?? 0
    if (s.recoveryRevision === revision) return
    const snapshot = JSON.parse(JSON.stringify(s.handle.document))
    s.recoveryWrite = s.db
      .autosave(snapshot)
      .then(() => {
        s.recoveryRevision = revision
      })
      .finally(() => {
        s.recoveryWrite = undefined
      })
    await s.recoveryWrite
  }
  async recover(owner: number): Promise<ProjectHandle> {
    const s = this.require(owner)
    this.writable(s)
    if (s.saving || s.removing?.size) throw Error('Project has an operation in progress')
    const epoch = this.epoch(owner)
    const value = await s.db?.recovery()
    if (!value) throw Error('No recovery snapshot')
    if (
      this.sessions.get(owner) !== s ||
      this.epoch(owner) !== epoch ||
      s.closing ||
      s.saving ||
      s.removing?.size
    )
      throw Error('Project changed during recovery')
    const document = parseProjectDocument(value)
    if (document.id !== s.handle.document.id) throw Error('Recovery project identity mismatch')
    this.releaseAnalysis(owner)
    s.removals?.clear()
    s.removed?.clear()
    s.handle.document = document
    s.handle.binaryStates = Object.fromEntries(
      document.binaries.map((binary) => [binary.id, { binaryId: binary.id, status: 'unchecked' }])
    )
    s.handle.binaryStatus = 'unchecked'
    delete s.handle.resolvedBinaryPath
    clearTimeout(s.timer)
    s.handle.state = 'Dirty'
    s.revision = (s.revision ?? 0) + 1
    s.recoveryRevision = s.revision
    if (document.schemaVersion === 1 && document.binaries.length <= 1) await this.checkBinary(owner)
    s.handle.recoveryAvailable = false
    return this.get(owner)!
  }
  async read(owner: number, runId: string, method: string, args: JsonValue[]): Promise<JsonValue> {
    const h = this.require(owner).handle
    const run = h.document.runs.find((row) => row.id === runId)
    if (!run) throw Error('Unknown analysis run')
    if (method === 'getFunctions') return JSON.parse(JSON.stringify(run.functions))
    const key = JSON.stringify(args)
    const entry = run.cache.findLast(
      (row) => row.method === method && JSON.stringify(row.args) === key
    )
    if (method === 'getBinaryInfo') {
      const binary = h.document.binaries.find((row) => row.id === run.binaryId)
      const saved = fields(entry?.value)
      return JSON.parse(
        JSON.stringify(saved ? { ...saved, path: binary!.info.path } : binary!.info)
      )
    }
    if (method === 'getAnalysisProvenance') return JSON.parse(JSON.stringify(run.provenance))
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
    return this.clearSelectedCache(
      owner,
      s,
      (run) => !engine || run.provenance.engineId === engine,
      filter
    )
  }
  async clearBinaryCache(
    owner: number,
    projectId: string,
    binaryId: string,
    filter: ProjectCacheFilter = {}
  ): Promise<ProjectHandle> {
    const s = this.workspaceProject(owner, projectId)
    this.workspaceBinary(s, binaryId)
    return this.clearSelectedCache(owner, s, (run) => run.binaryId === binaryId, filter)
  }
  private clearSelectedCache(
    owner: number,
    s: Session,
    select: (run: ProjectRun) => boolean,
    filter: ProjectCacheFilter
  ): ProjectHandle {
    const observed = [...(this.observed.get(owner)?.values() ?? [])]
    const saved = new Map(s.handle.document.runs.map((run) => [run.id, run]))
    const selected = [...saved.values(), ...observed.filter((run) => !saved.has(run.id))].filter(
      select
    )
    const matches = (entry: ProjectRun['cache'][number]): boolean =>
      (!filter.methods?.length || filter.methods.includes(entry.method)) &&
      (!filter.before || entry.createdAt < filter.before)
    if (filter.budgetBytes === undefined) {
      for (const run of selected) run.cache = run.cache.filter((entry) => !matches(entry))
    } else {
      const entries = selected
        .flatMap((run) =>
          run.cache.filter(matches).map((entry) => ({
            entry,
            bytes: Buffer.byteLength(JSON.stringify(entry))
          }))
        )
        .sort((a, b) => a.entry.createdAt.localeCompare(b.entry.createdAt))
      let total = entries.reduce((sum, item) => sum + item.bytes, 0)
      const evicted = new Set<ProjectRun['cache'][number]>()
      for (const item of entries) {
        if (total <= filter.budgetBytes) break
        evicted.add(item.entry)
        total -= item.bytes
      }
      for (const run of selected) run.cache = run.cache.filter((entry) => !evicted.has(entry))
    }
    for (const run of observed.filter(select)) {
      const canonical = saved.get(run.id)
      if (canonical) run.cache = structuredClone(canonical.cache)
    }
    this.dirty(s)
    this.schedule(s)
    return this.get(owner)!
  }
  private removalInfo(
    s: Session,
    binaryId: string
  ): {
    counts: Omit<RemoveImpact, 'token'>
    signature: string
    matches: (value: JsonValue) => boolean
  } {
    const document = s.handle.document
    const runs = new Set(document.runs.filter((run) => run.binaryId === binaryId).map((r) => r.id))
    const annotations = document.annotations.filter(
      (annotation) => annotation.binaryId === binaryId
    )
    const legacy =
      document.schemaVersion === 1 && document.binaries.length === 1
        ? document.binaries.find((row) => row.id === binaryId)
        : undefined
    const matches = (value: JsonValue): boolean =>
      referencesBinary(value, binaryId, runs) ||
      (!!legacy && legacyComparisonOwnedBy(value, legacy))
    const comparisons = document.comparisons.filter(matches)
    return {
      counts: { annotations: annotations.length, runs: runs.size, comparisons: comparisons.length },
      signature: JSON.stringify([
        annotations.map((a) => [a.id, a.updatedAt]),
        [...runs],
        comparisons
      ]),
      matches
    }
  }
  removeImpact(owner: number, projectId: string, binaryId: string): RemoveImpact {
    const s = this.workspaceProject(owner, projectId)
    this.workspaceBinary(s, binaryId)
    const { counts, signature } = this.removalInfo(s, binaryId)
    const impact = { ...counts, token: randomUUID() }
    s.removals ??= new Map()
    s.removals.set(binaryId, { impact, signature })
    return { ...impact }
  }
  async removeBinary(
    owner: number,
    projectId: string,
    binaryId: string,
    token: string,
    beforeRemove?: BeforeRemoveBinary
  ): Promise<ProjectHandle> {
    const s = this.workspaceProject(owner, projectId)
    this.workspaceBinary(s, binaryId)
    const request = s.removals?.get(binaryId)
    const verifyImpact = (): ReturnType<ProjectManager['removalInfo']> => {
      const current = this.removalInfo(s, binaryId)
      if (!request || request.impact.token !== token || request.signature !== current.signature)
        throw Error('Removal confirmation is invalid or stale; review the impact again')
      return current
    }
    verifyImpact()
    s.removals!.delete(binaryId)
    const epoch = this.epoch(owner)
    s.removing ??= new Set()
    s.removing.add(binaryId)
    try {
      await beforeRemove?.(owner, projectId, binaryId)
      if (this.epoch(owner) !== epoch || this.workspaceProject(owner, projectId) !== s)
        throw Error('Project changed during binary removal')
      const { matches } = verifyImpact()
      const document = this.multiDocument(s.handle.document)
      document.binaries = document.binaries.filter((b) => b.id !== binaryId)
      document.annotations = document.annotations.filter((a) => a.binaryId !== binaryId)
      document.runs = document.runs.filter((r) => r.binaryId !== binaryId)
      document.comparisons = document.comparisons.filter((row) => !matches(row))
      document.binaryWorkspaces = (document.binaryWorkspaces ?? []).filter(
        (w) => w.binaryId !== binaryId
      )
      for (const { view } of document.binaryWorkspaces) omitComparisons(view, matches)
      omitComparisons(document.workspace, matches)
      if (document.tabs) {
        const tabs = document.tabs
        tabs.tabs = tabs.tabs.filter((tab) => tab.binaryId !== binaryId)
        tabs.closed = tabs.closed.filter((tab) => tab.binaryId !== binaryId)
        tabs.mru = tabs.mru.filter((id) => id !== binaryId)
        if (tabs.activeBinaryId === binaryId)
          tabs.activeBinaryId = tabs.mru[0] ?? tabs.tabs[0]?.binaryId ?? null
      }
      s.handle.document = parseProjectDocument(document)
      s.removed ??= new Set()
      s.removed.add(binaryId)
      if (s.handle.binaryStates) delete s.handle.binaryStates[binaryId]
      for (const [key, binding] of this.observationBindings)
        if (
          key.startsWith(`${owner}:`) &&
          binding.projectId === projectId &&
          binding.binaryId === binaryId
        )
          this.observationBindings.delete(key)
      this.binaries.set(
        owner,
        (this.binaries.get(owner) ?? []).filter((row) => row.id !== binaryId)
      )
      const observed = this.observed.get(owner)
      for (const [key, run] of observed ?? []) if (run.binaryId === binaryId) observed!.delete(key)
      this.dirty(s)
      this.schedule(s)
      return this.get(owner)!
    } finally {
      s.removing.delete(binaryId)
    }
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
      for (const key of this.observationBindings.keys())
        if (key.startsWith(`${owner}:`)) this.observationBindings.delete(key)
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
    const keyForBinding = `${owner}:${sid}`
    const binding = this.observationBindings.get(keyForBinding)
    const epoch = this.epoch(owner)
    const belongs = (): boolean => {
      const s = this.sessions.get(owner)
      if (
        this.epoch(owner) !== epoch ||
        this.observationBindings.get(keyForBinding) !== binding ||
        s?.closing
      )
        return false
      if (!binding) return s?.handle.document.schemaVersion !== 2
      return (
        binding.epoch === epoch &&
        s?.handle.document.id === binding.projectId &&
        !s.handle.readOnly &&
        !s.removing?.has(binding.binaryId) &&
        !s.removed?.has(binding.binaryId) &&
        s.handle.document.binaries.some((b) => b.id === binding.binaryId)
      )
    }
    if (!belongs()) return
    try {
      const session = this.engineManager.getSession(sid)
      const identity = this.engineManager.getIdentity(sid)
      const provenance = await this.engineManager.getProvenance(sid)
      if (expectedEpoch !== undefined && expectedEpoch !== this.epoch(owner)) return
      if (!belongs()) return
      let binaries = this.binaries.get(owner)
      if (!binaries) {
        binaries = []
        this.binaries.set(owner, binaries)
      }
      let binary = binding
        ? this.sessions
            .get(owner)
            ?.handle.document.binaries.find(
              (b) =>
                b.id === binding.binaryId &&
                b.sha256 === identity.binarySha256 &&
                b.size === identity.size
            )
        : binaries.find((row) => row.sha256 === identity.binarySha256)
      if (binding && !binary) return
      if (!binary) {
        const existing = this.sessions
          .get(owner)
          ?.handle.document.binaries.find((row) => row.sha256 === identity.binarySha256)
        const info = await this.engineManager.backend(sid).getBinaryInfo(sid)
        if (!belongs()) return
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
      const s = this.sessions.get(owner)
      if (
        binding &&
        method === 'getBinaryInfo' &&
        s &&
        !s.handle.readOnly &&
        value &&
        typeof value === 'object' &&
        'entry' in value
      ) {
        const document = structuredClone(s.handle.document)
        const target = document.binaries.find((row) => row.id === binding.binaryId)!
        target.info = {
          ...value,
          path: target.originalPath,
          size: target.size
        } as ProjectBinary['info']
        s.handle.document = parseProjectDocument(document)
      }
      const key = JSON.stringify([
        sid,
        session.analysisRevision,
        provenance.analysisConfigHash,
        binary.id
      ])
      let runs = this.observed.get(owner)
      if (!runs) {
        runs = new Map()
        this.observed.set(owner, runs)
      }
      let run = runs.get(key)
      if (!run) {
        if (s && s.handle.document.runs.length >= 128) return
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
    const session = this.sessions.get(owner)
    const binding = this.observationBindings.get(`${owner}:${sid}`)
    if (
      session?.closing ||
      session?.removing?.has(run.binaryId) ||
      session?.removed?.has(run.binaryId)
    )
      return
    if (
      session?.handle.document.schemaVersion === 2 &&
      (!binding ||
        binding.epoch !== this.epoch(owner) ||
        binding.projectId !== session.handle.document.id ||
        binding.binaryId !== run.binaryId ||
        session.handle.readOnly)
    )
      return
    run.cache.push({
      id: randomUUID(),
      method,
      args: JSON.parse(JSON.stringify(args)),
      status: /unsupported|not available|not supported/i.test(message) ? 'unsupported' : 'failed',
      warnings: [message],
      createdAt: new Date().toISOString()
    })
    if (run.cache.length > 512) run.cache.shift()
    if (session && !session.handle.readOnly) {
      this.mergeObserved(owner)
      this.dirty(session)
      this.schedule(session)
    }
  }
  private mergeObserved(owner: number): void {
    const s = this.sessions.get(owner)
    if (!s || s.handle.readOnly || s.closing) return
    const h = s.handle
    if (h.document.schemaVersion === 1)
      for (const binary of this.binaries.get(owner) ?? [])
        if (
          h.document.binaries.length < 32 &&
          !h.document.binaries.some((row) => row.id === binary.id)
        )
          h.document.binaries.push(structuredClone(binary))
    for (const run of this.observed.get(owner)?.values() ?? []) {
      if (
        s.removing?.has(run.binaryId) ||
        s.removed?.has(run.binaryId) ||
        !h.document.binaries.some((row) => row.id === run.binaryId)
      )
        continue
      const index = h.document.runs.findIndex((row) => row.id === run.id)
      if (index >= 0) h.document.runs[index] = structuredClone(run)
      else if (h.document.runs.length < 128) h.document.runs.push(structuredClone(run))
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
      if (s.saving || s.removing?.size) {
        this.schedule(s)
        return
      }
      void this.writeRecovery(s).catch(() => {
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
