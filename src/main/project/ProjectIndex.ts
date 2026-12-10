import { randomUUID } from 'node:crypto'
import type {
  ProjectIndexRequest,
  ProjectIndexStatus,
  ProjectIndexTask
} from '../../shared/project-index.ts'
import type { ProjectDatabase } from './ProjectDatabase.ts'

interface OwnedJob {
  owner: number
  task: ProjectIndexTask
  db: ProjectDatabase
  done: Promise<void>
}
/** Only Main supplies the trusted owner-checked database accessor. */
export class ProjectIndexManager {
  private jobs = new Map<string, OwnedJob>()
  private readonly database: (owner: number) => ProjectDatabase
  constructor(database: (owner: number) => ProjectDatabase) {
    this.database = database
  }
  status(owner: number): Promise<ProjectIndexStatus> {
    return this.database(owner).indexStatus()
  }
  start(
    owner: number,
    request: ProjectIndexRequest,
    onTask?: (task: ProjectIndexTask) => void
  ): ProjectIndexTask {
    const db = this.database(owner)
    if ([...this.jobs.values()].some((job) => job.owner === owner && job.task.state === 'running'))
      throw new Error('An index task is already running')
    // Bounded retained history; active tasks are never evicted.
    for (const [id, job] of this.jobs)
      if (job.task.state !== 'running' && this.jobs.size >= 100) this.jobs.delete(id)
    const task: ProjectIndexTask = {
      id: randomUUID(),
      request: structuredClone(request),
      state: 'running',
      completed: 0,
      total: 0,
      changed: 0,
      cancelRequested: false,
      startedAt: new Date().toISOString()
    }
    const publish = (): void => {
      try {
        onTask?.(structuredClone(task))
      } catch {
        /* observers cannot fail work */
      }
    }
    const job: OwnedJob = { owner, task, db, done: Promise.resolve() }
    this.jobs.set(task.id, job)
    job.done = db
      .startIndex(request, (progress) => {
        Object.assign(task, progress)
        publish()
      })
      .then(
        (result) => {
          Object.assign(task, result)
        },
        (error) => {
          task.state = 'failed'
          task.changed = 0
          task.error = error instanceof Error ? error.message : String(error)
        }
      )
      .finally(() => {
        task.finishedAt = new Date().toISOString()
        publish()
      })
    publish()
    return structuredClone(task)
  }
  private owned(owner: number, id: string): OwnedJob {
    const job = this.jobs.get(id)
    if (!job || job.owner !== owner) throw new Error('Index task not found')
    return job
  }
  get(owner: number, id: string): ProjectIndexTask {
    return structuredClone(this.owned(owner, id).task)
  }
  cancel(owner: number, id: string): ProjectIndexTask {
    const job = this.owned(owner, id)
    if (job.task.state === 'running') {
      job.task.cancelRequested = true
      void job.db.cancelIndex().catch(() => {})
    }
    return structuredClone(job.task)
  }
  async close(owner: number): Promise<void> {
    const jobs = [...this.jobs.values()].filter((job) => job.owner === owner)
    for (const job of jobs)
      if (job.task.state === 'running') {
        job.task.cancelRequested = true
        await job.db.cancelIndex()
      }
    await Promise.all(jobs.map((job) => job.done))
    for (const job of jobs) this.jobs.delete(job.task.id)
  }
}
