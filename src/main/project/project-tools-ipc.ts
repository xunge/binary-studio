import { app, dialog, ipcMain, type IpcMainInvokeEvent } from 'electron'
import { join } from 'node:path'
import { ProjectIndexManager } from './ProjectIndex'
import { ProjectArchive } from './archive/ProjectArchive'
import { ProjectResourceManager } from './ProjectResources'
import { z } from 'zod'
import { PROJECT_INDEX_CATEGORIES, type ProjectIndexTask } from '../../shared/project-index'
import type { ArchiveTask, ArchivePreview } from '../../shared/archive'
import type { ProjectManager } from './ProjectManager'
import type { BackgroundTask } from '../../shared/tasks'
import type { EngineManager } from '../engines/core/EngineManager'

export function registerProjectTools(
  manager: ProjectManager,
  engines: EngineManager,
  trusted: (event: IpcMainInvokeEvent) => boolean
): {
  close: (owner: number) => Promise<void>
} {
  const indexes = new ProjectIndexManager((owner) => manager.database(owner))
  const archives = new ProjectArchive(manager)
  const resources = new ProjectResourceManager(
    manager,
    join(app.getPath('userData'), 'project-resources')
  )
  const previews = new Map<number, { path: string; preview: ArchivePreview }>()
  const scanning = new Map<number, AbortController>()
  const previewWork = new Map<number, Promise<ArchivePreview>>()
  const generations = new Map<number, number>()
  const indexJobs = new Map<string, { owner: number; projectId: string; job: ProjectIndexTask }>()
  const archiveJobs = new Map<string, ArchiveTask>()
  const importedResources = new Map<
    string,
    { projectId: string; files: Array<{ path: string; runId: string }> }
  >()
  const indexRequest = z
    .object({
      mode: z.enum(['full', 'incremental', 'category', 'cleanup', 'recover']),
      categories: z.array(z.enum(PROJECT_INDEX_CATEGORIES)).min(1).max(8).optional()
    })
    .strict()
  const id = z.string().uuid()
  const startIndex = (owner: number, request: z.infer<typeof indexRequest>): ProjectIndexTask => {
    const project = manager.get(owner)
    if (!project?.path) throw Error('Save the project before managing its saved index')
    if (project.readOnly) throw Error('Project is read only')
    return indexes.start(owner, request, (job) => {
      while (indexJobs.size >= 100 && !indexJobs.has(job.id)) {
        const old = [...indexJobs].find(([, row]) => row.job.state !== 'running')
        if (!old) break
        indexJobs.delete(old[0])
      }
      indexJobs.set(job.id, { owner, projectId: project.document.id, job })
    })
  }
  archives.onUpdate = (job): void => {
    while (archiveJobs.size >= 64 && !archiveJobs.has(job.id))
      archiveJobs.delete(archiveJobs.keys().next().value!)
    archiveJobs.set(job.id, job)
    if (job.state !== 'running') {
      const managed = importedResources.get(job.id)
      importedResources.delete(job.id)
      if (job.state === 'completed' && managed)
        resources.registerNative(managed.projectId, job.path!, managed.files)
    }
  }
  const elapsed = (job: { startedAt: string; finishedAt?: string }): number =>
    Math.max(
      0,
      (job.finishedAt ? Date.parse(job.finishedAt) : Date.now()) - Date.parse(job.startedAt)
    )
  const methods = [
    'projectIndexStatus',
    'projectIndexStart',
    'projectIndexGet',
    'projectIndexCancel',
    'projectTasks',
    'projectTaskCancel',
    'projectTaskRetry',
    'projectArchiveExport',
    'projectArchivePreview',
    'projectArchiveCancelPreview',
    'projectArchiveImport',
    'projectArchiveGet',
    'projectArchiveCancel',
    'projectResources',
    'projectResourcePreview',
    'projectResourceClean'
  ] as const
  for (const method of methods)
    ipcMain.handle(`analysis:${method}`, async (event, ...args: unknown[]): Promise<unknown> => {
      if (!trusted(event)) throw Error('Untrusted IPC sender')
      const owner = event.sender.id
      const generation = generations.get(owner) ?? 0
      if (method === 'projectIndexStatus') return indexes.status(owner)
      if (method === 'projectIndexStart') return startIndex(owner, indexRequest.parse(args[0]))
      if (method === 'projectIndexGet') return indexes.get(owner, id.parse(args[0]))
      if (method === 'projectIndexCancel') return indexes.cancel(owner, id.parse(args[0]))
      if (method === 'projectTasks') {
        const projectId = manager.get(owner)?.document.id ?? ''
        const tasks: BackgroundTask[] = [...indexJobs.values()]
          .filter((row) => row.owner === owner && row.projectId === projectId)
          .map(({ job }) => ({
            id: job.id,
            sessionId: projectId,
            kind: 'Indexing',
            label: `Project search index · ${job.request.mode}`,
            state: job.cancelRequested && job.state === 'running' ? 'cancelling' : job.state,
            elapsedMs: elapsed(job),
            completed: job.completed,
            total: job.total,
            error: job.error,
            cancellable: true,
            retryable: true
          }))
        for (const job of archiveJobs.values())
          if (job.owner === owner)
            tasks.push({
              id: job.id,
              sessionId: projectId,
              kind: 'Export',
              label: job.kind,
              state: job.cancelRequested && job.state === 'running' ? 'cancelling' : job.state,
              elapsedMs: elapsed(job),
              completed: job.completedBytes,
              total: job.totalBytes,
              error: job.error,
              cancellable: true,
              retryable: false
            })
        return tasks
      }
      if (method === 'projectTaskCancel') {
        const taskId = id.parse(args[0])
        if (indexJobs.has(taskId)) indexes.cancel(owner, taskId)
        else archives.cancel(owner, taskId)
        return
      }
      if (method === 'projectTaskRetry') {
        const job = indexes.get(owner, id.parse(args[0]))
        if (!['failed', 'cancelled'].includes(job.state))
          throw Error('Only failed or cancelled index tasks can be retried')
        return startIndex(owner, job.request)
      }
      if (method === 'projectArchiveGet') return archives.get(owner, id.parse(args[0]))
      if (method === 'projectArchiveCancel') return archives.cancel(owner, id.parse(args[0]))
      if (method === 'projectArchiveExport') {
        const options = z
          .object({
            includeOriginalBinary: z.boolean(),
            binaryIds: z.array(z.string().uuid()).max(32).optional(),
            skipMissingBinaries: z.boolean().optional(),
            includeEngineResources: z.boolean()
          })
          .strict()
          .parse(args[0])
        const project = manager.get(owner)
        const epoch = manager.epoch(owner)
        if (!project?.path) throw Error('Save the project before portable export')
        const picked = await dialog.showSaveDialog({
          title: 'Export Portable Project · explicitly saved version',
          defaultPath: `${project.document.name}.bstudiox`,
          filters: [{ name: 'Binary Studio Portable', extensions: ['bstudiox'] }]
        })
        if (picked.canceled || !picked.filePath || event.sender.isDestroyed()) return null
        if (
          manager.get(owner)?.document.id !== project.document.id ||
          manager.epoch(owner) !== epoch ||
          (generations.get(owner) ?? 0) !== generation
        )
          throw Error('Project changed while choosing destination')
        return archives.startExport(owner, picked.filePath, {
          ...options,
          engineResources: resources.engineResources(owner)
        })
      }
      if (method === 'projectArchiveCancelPreview') {
        generations.set(owner, (generations.get(owner) ?? 0) + 1)
        scanning.get(owner)?.abort()
        previews.delete(owner)
        return
      }
      if (method === 'projectArchivePreview') {
        if (scanning.has(owner)) throw Error('An archive preview is already running')
        const controller = new AbortController()
        scanning.set(owner, controller)
        const timeout = setTimeout(() => controller.abort(), 10 * 60000)
        try {
          const chosen = await dialog.showOpenDialog({
            title: 'Import Portable Project · verify before extraction',
            properties: ['openFile'],
            filters: [{ name: 'Binary Studio Portable', extensions: ['bstudiox'] }]
          })
          if (
            chosen.canceled ||
            !chosen.filePaths[0] ||
            controller.signal.aborted ||
            event.sender.isDestroyed()
          )
            return null
          previews.delete(owner)
          const work = archives.preview(chosen.filePaths[0], controller.signal)
          previewWork.set(owner, work)
          const preview = await work
          if (
            controller.signal.aborted ||
            event.sender.isDestroyed() ||
            (generations.get(owner) ?? 0) !== generation
          )
            throw Error('Archive preview cancelled')
          const settings = engines.getSettings()
          for (const run of preview.manifest.runs) {
            const config = settings.engines[run.engineId as keyof typeof settings.engines]
            preview.warnings.push(
              !config || !config.enabled
                ? `Missing/disabled engine: ${run.engineId}`
                : `Engine ${run.engineId} configured; installed version and dependencies require explicit local detection. Expected ${run.engineVersion}.`
            )
          }
          previews.set(owner, { path: chosen.filePaths[0], preview })
          return preview
        } finally {
          clearTimeout(timeout)
          scanning.delete(owner)
          previewWork.delete(owner)
        }
      }
      if (method === 'projectArchiveImport') {
        const token = id.parse(args[0]),
          approved = previews.get(owner)
        if (!approved || approved.preview.token !== token)
          throw Error('A verified preview owned by this window is required')
        const chosen = await dialog.showSaveDialog({
          title: 'Choose a NEW directory for the imported project (never overwritten)',
          defaultPath: 'Imported Project',
          buttonLabel: 'Import here'
        })
        if (chosen.canceled || !chosen.filePath || event.sender.isDestroyed()) return null
        if (previews.get(owner) !== approved || (generations.get(owner) ?? 0) !== generation)
          throw Error('Archive approval was cancelled or window closed')
        previews.delete(owner)
        const task = archives.startImport(owner, approved.path, chosen.filePath, token)
        // Preserve only verified archive inventory; Renderer cannot nominate native resource paths.
        const native = approved.preview.manifest.files
          .filter((file) => file.kind === 'engine' && file.runId)
          .map((file) => ({ path: join(chosen.filePath!, file.path), runId: file.runId! }))
        if (native.length)
          importedResources.set(task.id, {
            projectId: approved.preview.manifest.projectId,
            files: native
          })
        return task
      }
      if (method === 'projectResources') return resources.usage(owner)
      if (method === 'projectResourcePreview')
        return resources.preview(owner, z.enum(['cache', 'index', 'temporary']).parse(args[0]))
      if (method === 'projectResourceClean') {
        const token = id.parse(args[0])
        return resources.clean(owner, token, () => {
          startIndex(owner, { mode: 'full' })
        })
      }
      throw Error('Unknown project tool operation')
    })
  return {
    close: async (owner): Promise<void> => {
      generations.set(owner, (generations.get(owner) ?? 0) + 1)
      scanning.get(owner)?.abort()
      previews.delete(owner)
      resources.close(owner)
      await Promise.all([
        indexes.close(owner),
        archives.close(owner),
        previewWork.get(owner)?.catch(() => {})
      ])
      for (const [key, row] of indexJobs) if (row.owner === owner) indexJobs.delete(key)
      for (const [key, row] of archiveJobs) if (row.owner === owner) archiveJobs.delete(key)
    }
  }
}
