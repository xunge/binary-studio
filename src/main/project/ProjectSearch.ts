import type { LiveProjectSearch } from '../workspace/WorkspaceLiveSearch.ts'
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { PROJECT_INDEX_CATEGORIES } from '../../shared/project-index.ts'
import type {
  ProjectSearchJob,
  ProjectSearchPage,
  ProjectSearchRequest,
  ProjectSearchResult
} from '../../shared/project-search.ts'
import type { ProjectManager } from './ProjectManager.ts'

const id = z.string().uuid()
const requestSchema = z
  .object({
    text: z.string().trim().min(1).max(512),
    scope: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('current'), binaryId: id }).strict(),
      z.object({ kind: z.literal('open'), binaryIds: z.array(id).max(32) }).strict(),
      z.object({ kind: z.literal('project') }).strict()
    ]),
    kinds: z
      .array(z.enum(PROJECT_INDEX_CATEGORIES))
      .min(1)
      .max(PROJECT_INDEX_CATEGORIES.length)
      .optional(),
    source: z.enum(['saved-index', 'live']).default('saved-index')
  })
  .strict()

interface SearchEntry {
  owner: number
  binding: ReturnType<ProjectManager['projectSearchBinding']>
  job: ProjectSearchJob
  results: ProjectSearchResult[]
  version?: string
  startedAt: number
  controller: AbortController
  validateLive?: () => void
}
export class ProjectSearch {
  private readonly jobs = new Map<string, SearchEntry>()
  private running = 0
  private readonly projects: ProjectManager
  private readonly live?: LiveProjectSearch
  constructor(projects: ProjectManager, live?: LiveProjectSearch) {
    this.projects = projects
    this.live = live
  }

  start(owner: number, projectId: string, input: unknown): ProjectSearchJob {
    const request = requestSchema.parse(input)
    const requested =
      request.scope.kind === 'current'
        ? [request.scope.binaryId]
        : request.scope.kind === 'open'
          ? [...new Set(request.scope.binaryIds)]
          : undefined
    const binding = this.projects.projectSearchBinding(owner, projectId, requested)
    if (request.source === 'live' && !this.live)
      throw Error(
        'Live cross-file search is unavailable. Use the live binary’s Search panel or the saved project index.'
      )
    if (this.running >= 2) throw Error('Project search concurrency limit reached')
    while (this.jobs.size >= 8) {
      const oldest = [...this.jobs.values()].find((entry) => entry.job.state !== 'running')
      if (!oldest) throw Error('Project search result budget reached')
      this.jobs.delete(oldest.job.id)
    }
    const entry: SearchEntry = {
      owner,
      binding,
      job: {
        id: randomUUID(),
        projectId,
        source: request.source,
        state: 'running',
        count: 0,
        truncated: false,
        warnings: [],
        elapsedMs: 0
      },
      results: [],
      controller: new AbortController(),
      startedAt: performance.now()
    }
    this.jobs.set(entry.job.id, entry)
    this.running++
    void this.execute(entry, request)
    return structuredClone(entry.job)
  }

  private owned(owner: number, projectId: string, jobId: string): SearchEntry {
    const entry = this.jobs.get(jobId)
    if (!entry || entry.owner !== owner || entry.job.projectId !== projectId)
      throw Error('Search does not belong to this project owner')
    return entry
  }
  private validate(entry: SearchEntry): void {
    const latest = this.projects.projectSearchBinding(
      entry.owner,
      entry.job.projectId,
      entry.binding.binaryIds
    )
    if (latest.epoch !== entry.binding.epoch || latest.database !== entry.binding.database)
      throw Error('Project changed; restart the search')
  }

  private async execute(entry: SearchEntry, request: ProjectSearchRequest): Promise<void> {
    try {
      if (request.source === 'live') {
        const response = await this.live!(
          entry.owner,
          entry.job.projectId,
          entry.binding.binaryIds,
          request,
          entry.controller.signal
        )
        if (entry.job.state !== 'running') return
        this.validate(entry)
        entry.results = response.results
        entry.job.truncated = response.truncated
        entry.job.warnings = response.warnings
        entry.validateLive = response.validate
        entry.job.count = response.results.length
        entry.job.state = 'completed'
        return
      }
      const response = await entry.binding.database?.searchWorkspaceIndex(
        request.text,
        entry.binding.binaryIds,
        request.kinds
      )
      if (entry.job.state !== 'running') return
      this.validate(entry)
      if (response) {
        entry.results = response.results.toSorted(
          (a, b) =>
            a.binaryName.localeCompare(b.binaryName) ||
            a.binaryId.localeCompare(b.binaryId) ||
            a.kind.localeCompare(b.kind) ||
            a.id.localeCompare(b.id)
        )
        entry.version = response.version
        entry.job.truncated = response.truncated
        entry.job.warnings = response.warnings
      } else entry.job.warnings = ['Save the project to search its saved index.']
      entry.job.count = entry.results.length
      entry.job.state = 'completed'
    } catch (error) {
      if (entry.job.state !== 'running') return
      entry.job.state = 'failed'
      entry.job.error = String(error).slice(0, 1024)
    } finally {
      entry.job.elapsedMs = performance.now() - entry.startedAt
      this.running--
    }
  }

  async page(
    owner: number,
    projectId: string,
    jobId: string,
    offset = 0,
    limit = 50
  ): Promise<ProjectSearchPage> {
    if (
      !Number.isInteger(offset) ||
      offset < 0 ||
      offset > 200 ||
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 50
    )
      throw Error('Invalid project search page')
    const entry = this.owned(owner, projectId, jobId)
    this.validate(entry)
    if (entry.job.state === 'completed') entry.validateLive?.()
    if (entry.job.state === 'completed' && entry.binding.database && entry.version !== undefined) {
      const latest = await entry.binding.database.workspaceIndexVersion()
      this.validate(entry)
      this.owned(owner, projectId, jobId)
      if (latest !== entry.version) throw Error('Saved index changed; restart the search')
    }
    const end = Math.min(offset + limit, entry.results.length)
    return {
      ...structuredClone(entry.job),
      results: structuredClone(entry.results.slice(offset, end)),
      nextOffset: end < entry.results.length ? end : undefined
    }
  }

  cancel(owner: number, projectId: string, jobId: string): void {
    const entry = this.owned(owner, projectId, jobId)
    if (entry.job.state !== 'running' && entry.job.state !== 'completed') return
    entry.controller.abort()
    entry.results = []
    entry.validateLive = undefined
    entry.job.count = 0
    entry.job.truncated = false
    entry.job.state = 'cancelled'
    entry.job.elapsedMs = performance.now() - entry.startedAt
  }

  close(owner: number): void {
    for (const entry of this.jobs.values()) {
      if (entry.owner !== owner) continue
      this.cancel(owner, entry.job.projectId, entry.job.id)
      this.jobs.delete(entry.job.id)
    }
  }
}
