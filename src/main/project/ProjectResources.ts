import { randomUUID } from 'node:crypto'
import { join, resolve } from 'node:path'
import { lstat, readdir, rm } from 'node:fs/promises'
import type { ProjectDocument } from '../../shared/project.ts'
import type { ProjectManager } from './ProjectManager.ts'
import type {
  ProjectResources as Usage,
  ResourceAction,
  ResourceImpact
} from '../../shared/project-tools.ts'

/** Only private, Main-managed paths can be removed; project contents never supply deletion paths. */
export class ProjectResourceManager {
  private approvals = new Map<
    string,
    {
      owner: number
      epoch: number
      expires: number
      impact: ResourceImpact
      inventory?: string
      cacheSignature?: string
    }
  >()
  private native = new Map<string, Array<{ path: string; runId: string }>>()
  private projects: ProjectManager
  private root: string
  constructor(projects: ProjectManager, root: string) {
    this.projects = projects
    this.root = root
  }
  registerNative(
    projectId: string,
    projectPath: string,
    files: Array<{ path: string; runId: string }>
  ): void {
    this.native.set(`${projectId}:${resolve(projectPath)}`, files)
  }
  engineResources(owner: number): Array<{ path: string; runId: string }> {
    const project = this.projects.get(owner)
    return project ? (this.native.get(`${project.document.id}:${resolve(project.path)}`) ?? []) : []
  }
  private directory(owner: number): string {
    const project = this.projects.get(owner)
    if (!project) throw Error('No project open')
    return join(this.root, project.document.id, 'temporary')
  }
  private async safeDirectory(path: string): Promise<boolean> {
    // Do not follow a linked private root, project directory, or temporary directory.
    for (const directory of [this.root, join(path, '..'), path]) {
      try {
        const stat = await lstat(directory)
        if (!stat.isDirectory() || stat.isSymbolicLink())
          throw Error('Unsafe private resource directory')
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false
        throw error
      }
    }
    return true
  }
  private identity(stat: { dev: number; ino: number; size: number; mtimeMs: number }): string {
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeMs}`
  }
  private async inventory(
    path: string
  ): Promise<Array<{ path: string; bytes: number; identity: string }>> {
    if (!(await this.safeDirectory(path))) return []
    let entries
    try {
      entries = await readdir(path, { withFileTypes: true })
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
      throw error
    }
    if (entries.length > 2048) throw Error('Private resource inventory exceeds budget')
    const files: Array<{ path: string; bytes: number; identity: string }> = []
    for (const entry of entries) {
      const target = join(path, entry.name),
        stat = await lstat(target)
      if (!stat.isFile() || stat.isSymbolicLink())
        throw Error('Unexpected private resource type; manual inspection required')
      files.push({
        path: target,
        bytes: stat.size,
        identity: this.identity(stat)
      })
    }
    return files.sort((a, b) => a.path.localeCompare(b.path))
  }
  async usage(owner: number): Promise<Usage> {
    const usage = await this.projects.database(owner).resourceUsage()
    let nativeResources = 0
    for (const file of this.engineResources(owner)) {
      const stat = await lstat(file.path)
      if (stat.isFile() && !stat.isSymbolicLink()) nativeResources += stat.size
    }
    return {
      ...usage,
      snapshots: 0,
      nativeResources,
      temporary: (await this.inventory(this.directory(owner))).reduce(
        (n, file) => n + file.bytes,
        0
      ),
      notes: [
        'DB categories use allocated SQLite pages where dbstat is available; Unknown otherwise. Free pages and WAL are separate.',
        'Snapshots and native resource sizes count managed external files only. Public cached snapshots remain in analysis cache.',
        'Temporary cleanup covers this project’s private resource directory, never adjacent user files or active archive staging.',
        'Current engines require reanalysis; opaque resources are never executable native sessions. Imported resource registration lasts for this app process and this exact project path.'
      ]
    }
  }
  private guard(owner: number, epoch: number): void {
    if (this.projects.epoch(owner) !== epoch) throw Error('Project changed; review cleanup again')
    // A token is issued only for a writable handle. Replacing it changes the epoch.
    // This trusted accessor also rejects saving/closing without cloning the document.
    this.projects.database(owner)
  }
  private cacheSignature(document: ProjectDocument): string {
    return JSON.stringify(document.runs.map((run) => [run.id, run.cache.map((entry) => entry.id)]))
  }
  async preview(owner: number, action: ResourceAction): Promise<ResourceImpact> {
    const epoch = this.projects.epoch(owner)
    const project = this.projects.get(owner)
    if (!project || project.readOnly) throw Error('A writable project is required')
    const usage = await this.usage(owner)
    this.guard(owner, epoch)
    const count =
      action === 'cache'
        ? project.document.runs.reduce((n, r) => n + r.cache.length, 0)
        : action === 'index'
          ? (await this.projects.database(owner).indexStatus()).count
          : (await this.inventory(this.directory(owner))).length
    const bytes =
      action === 'cache'
        ? usage.categories.analysisCache
        : action === 'index'
          ? usage.categories.searchIndex
          : usage.temporary
    const impact: ResourceImpact = {
      token: randomUUID(),
      action,
      count,
      bytes,
      effects: [
        action === 'cache'
          ? 'Remove cached query results from the in-memory project; Save explicitly to persist. Function lists and historical comparisons remain.'
          : action === 'index'
            ? 'Replace only regenerable search tables from explicitly saved records.'
            : 'Remove only Main-managed temporary files. Active archive staging is excluded.',
        'Preserve annotations, renames, bookmarks, edit history, configuration, workspace and saved comparisons.',
        'Estimated allocation is not a promise of physical file shrinkage.'
      ]
    }
    const inventory =
      action === 'temporary'
        ? JSON.stringify(await this.inventory(this.directory(owner)))
        : undefined
    this.guard(owner, epoch)
    while (this.approvals.size >= 64) this.approvals.delete(this.approvals.keys().next().value!)
    this.approvals.set(impact.token, {
      owner,
      epoch,
      expires: Date.now() + 60000,
      impact,
      inventory,
      cacheSignature: action === 'cache' ? this.cacheSignature(project.document) : undefined
    })
    return impact
  }
  async clean(owner: number, token: string, rebuild: () => void): Promise<void> {
    const approval = this.approvals.get(token)
    if (
      !approval ||
      approval.owner !== owner ||
      approval.expires < Date.now() ||
      approval.epoch !== this.projects.epoch(owner)
    )
      throw Error('Cleanup preview expired or belongs to a different project')
    this.approvals.delete(token)
    this.guard(owner, approval.epoch)
    if (approval.impact.action === 'cache') {
      const current = this.projects.get(owner)
      if (!current || this.cacheSignature(current.document) !== approval.cacheSignature)
        throw Error('Cache inventory changed; review cleanup again')
      await this.projects.clearCache(owner)
    } else if (approval.impact.action === 'index') rebuild()
    else {
      const directory = this.directory(owner)
      const files = await this.inventory(directory)
      this.guard(owner, approval.epoch)
      if (JSON.stringify(files) !== approval.inventory)
        throw Error('Temporary inventory changed; review cleanup again')
      for (const file of files) {
        // Recheck the directory chain and this file only: total work stays linear.
        if (!(await this.safeDirectory(directory)))
          throw Error('Temporary inventory changed; cleanup stopped')
        const current = await lstat(file.path)
        this.guard(owner, approval.epoch)
        if (
          !current.isFile() ||
          current.isSymbolicLink() ||
          this.identity(current) !== file.identity
        )
          throw Error('Temporary inventory changed; cleanup stopped')
        await rm(file.path)
      }
    }
  }
  close(owner: number): void {
    for (const [token, approval] of this.approvals)
      if (approval.owner === owner) this.approvals.delete(token)
  }
}
