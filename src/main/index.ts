import { WorkspaceSessionManager } from './workspace/WorkspaceSessionManager'
import { registerWorkspaceSessionIpc } from './workspace/workspace-ipc'
import { registerProjectIpc } from './project/project-ipc'
import { BackgroundTasks } from './analysis/BackgroundTasks'
import { registerIRExportIpc } from './ipc/ir-export'
import type { BackgroundTask } from '../shared/tasks'
import type { SearchJob, CIndexJob } from '../shared/search'
import { registerLinearIpc } from './ipc/linear'
import { registerSearchIpc } from './ipc/search'
import type { SearchService } from './search/SearchService'
import { cancelAllFileStatistics, cancelFileStatistics } from './analysis/FileStatistics'
import { app, shell, BrowserWindow, ipcMain, Menu, dialog, type IpcMainInvokeEvent } from 'electron'
import { join } from 'path'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import icon from '../../resources/icon.png?asset'
import { rizinEngine } from './engines/RizinEngine'
import { AngrEngine } from './engines/angr/AngrEngine'
import { GhidraEngine } from './engines/ghidra/GhidraEngine'
import { Radare2Engine } from './engines/radare2/Radare2Engine'
import { engineIds } from '../shared/engines'
import { UnsupportedCapability } from './engines/core/BinaryAnalysisEngine'
import { csvCell } from '../shared/comparison-export'
import { ComparisonExport } from './analysis/ComparisonExport'
import { MultiEngineAnalysis } from './analysis/MultiEngineAnalysis'
import { z } from 'zod'
import { EngineManager } from './engines/core/EngineManager'
import { readFile, writeFile, rename } from 'node:fs/promises'
import { validateAnalysisRequest, type AnalysisChannel } from './ipc/validation'
import { releaseSessionsWhenWindowCloses } from './window-session-cleanup'
import { configureApplicationIdentity } from './app-identity'
configureApplicationIdentity(app)
const engineManager = new EngineManager()
engineManager.register(rizinEngine)
engineManager.register(new Radare2Engine())
engineManager.register(new GhidraEngine())
engineManager.register(new AngrEngine())
const comparisons = new MultiEngineAnalysis(
  engineManager,
  (owner, id) => {
    ownSession(Number(owner), id)
    const projects = projectServices?.manager,
      h = projects?.get(Number(owner))
    if (h?.document.schemaVersion === 2) {
      const sha = engineManager.getIdentity(id).binarySha256,
        binary = h.document.binaries.find((b) => b.sha256 === sha)
      if (binary) projects!.bindObservation(Number(owner), h.document.id, binary.id, id)
    }
  },
  async (owner, sid, method, args, value) => {
    const projects = projectServices?.manager
    if (projects)
      await projects.observe(Number(owner), sid, method, args, value, projects.epoch(Number(owner)))
  }
)
const comparisonExports = new ComparisonExport(comparisons, engineManager)
const channels = [
  'getIRPage',
  'getIRStatementDetail',
  'getIntermediateRepresentation',
  'getAnalysisProvenance',
  'checkEngine',
  'openBinary',
  'closeBinary',
  'analyzeBinary',
  'cancelAnalysis',
  'getBinaryInfo',
  'getFunctions',
  'getDisassembly',
  'getBasicBlocks',
  'getControlFlowGraph',
  'getFunctionCallGraph',
  'getStrings',
  'getSymbols',
  'getImports',
  'getExports',
  'getSections',
  'getSegments',
  'getBinaryOverview',
  'getXrefsTo',
  'getXrefsFrom',
  'getHexBytes',
  'getHexData',
  'decompileFunction'
] as const
const backgroundTasks = new BackgroundTasks()
const searchJobs = new Map<string, SearchJob | CIndexJob>()
let searchService: SearchService | undefined
let irExports: ReturnType<typeof registerIRExportIpc> | undefined
const ownedSessions = new Map<number, Set<string>>()
const sessionOwners = new Map<string, number>()
const workspaceOwnedSessions = new Set<string>()
function isTrustedRenderer(event: IpcMainInvokeEvent): boolean {
  const window = BrowserWindow.getAllWindows().find(
    (candidate) => candidate.webContents === event.sender
  )
  if (event.senderFrame !== event.sender.mainFrame) return false
  const frameUrl = event.senderFrame?.url
  if (!window || !frameUrl) return false
  try {
    const actual = new URL(frameUrl)
    if (is.dev && process.env.ELECTRON_RENDERER_URL)
      return actual.origin === new URL(process.env.ELECTRON_RENDERER_URL).origin
    return actual.protocol === 'file:' && actual.pathname.endsWith('/renderer/index.html')
  } catch {
    return false
  }
}
function ownSession(contentsId: number, sessionId: string): void {
  const sessions = ownedSessions.get(contentsId) || new Set<string>()
  sessions.add(sessionId)
  ownedSessions.set(contentsId, sessions)
  sessionOwners.set(sessionId, contentsId)
}
function forgetSession(contentsId: number, sessionId: string): void {
  const sessions = ownedSessions.get(contentsId)
  sessions?.delete(sessionId)
  sessionOwners.delete(sessionId)
  if (!sessions?.size) ownedSessions.delete(contentsId)
}
function releaseWindowSessions(contentsId: number): void {
  void workspaceSessions?.closeOwner(contentsId)
  void engineManager.cancelPending(String(contentsId), 'workbench')
  comparisonExports.cancelWindow(String(contentsId))
  void comparisons.closeWindow(String(contentsId))
  const sessions = ownedSessions.get(contentsId)
  ownedSessions.delete(contentsId)
  if (sessions) {
    for (const sessionId of sessions) {
      sessionOwners.delete(sessionId)
      cancelFileStatistics(sessionId)
      irExports?.cancelSession(sessionId)
      backgroundTasks.close(sessionId, false)
      for (const [id, job] of searchJobs) if (job.sessionId === sessionId) searchJobs.delete(id)
      void searchService?.closeSession(sessionId)
    }
    void Promise.allSettled([...sessions].map((sessionId) => engineManager.closeBinary(sessionId)))
  }
}
function createWindow(): void {
  const win = new BrowserWindow({
    title: 'Binary Studio',
    width: 1600,
    height: 1000,
    minWidth: 1180,
    minHeight: 760,
    backgroundColor: '#14161c',
    show: false,
    icon,
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  })
  win.once('ready-to-show', () => win.show())
  releaseSessionsWhenWindowCloses(win, releaseWindowSessions)
  win.webContents.setWindowOpenHandler(({ url }) => {
    try {
      if (new URL(url).protocol === 'https:') void shell.openExternal(url)
    } catch {
      /* Reject malformed external URLs. */
    }
    return { action: 'deny' }
  })
  if (is.dev && process.env.ELECTRON_RENDERER_URL) win.loadURL(process.env.ELECTRON_RENDERER_URL)
  else win.loadFile(join(__dirname, '../renderer/index.html'))
}
let workspaceSessions: WorkspaceSessionManager | undefined
let projectServices: ReturnType<typeof registerProjectIpc> | undefined
app.whenReady().then(async () => {
  projectServices = registerProjectIpc(
    engineManager,
    isTrustedRenderer,
    (owner, sid) => {
      if (!ownedSessions.get(owner)?.has(sid))
        throw Error('Analysis session does not belong to this window')
    },
    {
      sessions: () => workspaceSessions,
      closeOwner: async (owner) => {
        await comparisons.closeWindow(String(owner))
        await workspaceSessions?.closeOwner(owner)
      },
      beforeRemove: async (owner, projectId, binaryId) => {
        const binary = projectServices?.manager
          .get(owner)
          ?.document.binaries.find((b) => b.id === binaryId)
        if (binary) await comparisons.closeBinaryIdentity(String(owner), binary.sha256)
        await workspaceSessions?.closeBinary(owner, projectId, binaryId)
      }
    }
  )
  const projects = projectServices.manager
  workspaceSessions = new WorkspaceSessionManager(engineManager, {
    validate: (owner, binding) => projects.validateWorkspaceBinding(owner, binding),
    stage: (owner) => projects.flushRecovery(owner),
    acquired: (owner, context) => {
      workspaceOwnedSessions.add(context.sessionId)
      ownSession(owner, context.sessionId)
      projects.bindObservation(owner, context.projectId, context.binaryId, context.sessionId)
    },
    released: (owner, context) => {
      workspaceOwnedSessions.delete(context.sessionId)
      projects.unbindObservation(owner, context.sessionId)
      if (!engineManager.leaseCount(context.sessionId)) forgetSession(owner, context.sessionId)
    }
  })
  if (process.platform === 'darwin') app.dock?.setIcon(icon)
  app.setAboutPanelOptions({
    applicationName: 'Binary Studio',
    applicationVersion: app.getVersion(),
    iconPath: icon
  })
  const uuid = z.string().uuid(),
    engineId = z.enum(engineIds)
  const owns = (contents: number, session: string): void => {
    if (!ownedSessions.get(contents)?.has(session))
      throw new Error('Analysis session does not belong to this window')
  }
  registerLinearIpc(engineManager, isTrustedRenderer, owns)
  searchService = registerSearchIpc(engineManager, isTrustedRenderer, owns)
  searchService.onProgress((job) => {
    if (searchJobs.size >= 128 && !searchJobs.has(job.id))
      searchJobs.delete(searchJobs.keys().next().value!)
    searchJobs.set(job.id, job)
  })
  irExports = registerIRExportIpc({
    ipcMain,
    dialog,
    owner: (event, id) => {
      if (!isTrustedRenderer(event)) throw Error('Untrusted IPC sender')
      owns(event.sender.id, uuid.parse(id))
    },
    engine: (id) => engineManager.backend(id),
    verify: (id) => engineManager.verifySession(id),
    onStart: (id, label, cancel) => backgroundTasks.start(id, 'Export', label, cancel),
    onFinish: (token, error) => {
      if (typeof token === 'string') backgroundTasks.finish(token, error)
    }
  })
  for (const method of [
    'getBackgroundTasks',
    'cancelBackgroundTask',
    'retryBackgroundTask'
  ] as const)
    ipcMain.handle(`analysis:${method}`, async (event, session: unknown, id: unknown) => {
      if (!isTrustedRenderer(event)) throw Error('Untrusted IPC sender')
      const sid = uuid.parse(session)
      owns(event.sender.id, sid)
      if (method === 'retryBackgroundTask') await engineManager.verifySession(sid)
      if (method === 'getBackgroundTasks') {
        const jobs: BackgroundTask[] = [...searchJobs.values()]
          .filter((job) => job.sessionId === sid)
          .map((job) => ({
            id: job.id,
            sessionId: sid,
            kind: job.taskType === 'search' ? 'Search' : 'Indexing',
            label: job.taskType === 'search' ? 'Global search' : 'Explicit C index',
            state: job.state,
            elapsedMs: job.elapsedMs,
            error: job.error,
            cancellable: true,
            retryable: job.state === 'failed' || job.state === 'cancelled',
            ...(job.taskType === 'indexing'
              ? { completed: job.completedFunctions, total: job.totalFunctions }
              : {})
          }))
        const shared = engineManager.leaseCount(sid) > 1
        return [
          ...backgroundTasks.list(sid).map((task) => ({
            ...task,
            cancellable:
              task.cancellable && !(shared && ['Analysis', 'IR Query'].includes(task.kind))
          })),
          ...jobs
        ]
      }
      const taskId = uuid.parse(id),
        search = searchJobs.get(taskId)
      if (search) {
        if (search.sessionId !== sid) throw Error('Task ownership mismatch')
        if (method === 'retryBackgroundTask') {
          await searchService!.retryTask(sid, taskId)
          return undefined
        }
        if (search.taskType === 'search') await searchService!.cancelSearch(sid, taskId)
        else await searchService!.cancelCIndex(sid, taskId)
        return
      }
      if (method === 'cancelBackgroundTask') {
        const task = backgroundTasks.list(sid).find((row) => row.id === taskId)
        if (
          engineManager.leaseCount(sid) > 1 &&
          task &&
          ['Analysis', 'IR Query'].includes(task.kind)
        )
          throw Error(
            'Cannot terminate a native session retained by Compare; close Compare or wait for the query'
          )
        await backgroundTasks.cancel(sid, taskId)
      } else await backgroundTasks.retry(sid, taskId)
      return undefined
    })
  for (const channel of [
    'createComparison',
    'getComparison',
    'cancelComparisonTask',
    'retryComparisonTask',
    'closeComparison',
    'queryComparison',
    'exportComparison',
    'getComparisonExport',
    'cancelComparisonExport',
    'saveAnalysisData'
  ] as const)
    ipcMain.handle(`analysis:${channel}`, async (event, ...args: unknown[]) => {
      if (!isTrustedRenderer(event)) throw new Error('Untrusted IPC sender')
      const owner = String(event.sender.id)
      if (channel === 'saveAnalysisData') {
        const format = z.enum(['json', 'jsonl', 'csv']).parse(args[1])
        const text =
          format === 'jsonl'
            ? JSON.stringify(args[0]) + '\n'
            : format === 'csv'
              ? 'data\n' + csvCell(args[0]) + '\n'
              : JSON.stringify(args[0], null, 2)
        if (Buffer.byteLength(text) > 32 * 1024 * 1024)
          throw new Error('Analysis export exceeds 32 MiB')
        if (args[0] && typeof args[0] === 'object' && 'sessionId' in args[0]) {
          const id = uuid.parse(args[0].sessionId)
          owns(event.sender.id, id)
          await engineManager.verifySession(id)
        }
        const picked = await dialog.showSaveDialog({
          defaultPath: `binary-studio-analysis.${format}`,
          filters: [{ name: format.toUpperCase(), extensions: [format] }]
        })
        if (picked.canceled || !picked.filePath) return null
        await writeFile(picked.filePath, text, { mode: 0o600 })
        return picked.filePath
      }
      const id = uuid.parse(args[0])
      if (channel === 'createComparison') {
        owns(event.sender.id, id)
        return comparisons.create(
          owner,
          id,
          z.array(engineId).min(1).max(engineIds.length).parse(args[1]),
          z.number().int().min(1).max(2).default(2).parse(args[2])
        )
      }
      if (channel === 'getComparison')
        return comparisons.get(owner, id, z.number().int().min(-1).optional().parse(args[1]))
      if (channel === 'closeComparison') return comparisons.close(owner, id)
      if (channel === 'cancelComparisonTask')
        return comparisons.cancel(owner, id, engineId.parse(args[1]))
      if (channel === 'retryComparisonTask')
        return comparisons.retry(owner, id, engineId.parse(args[1]))
      if (channel === 'queryComparison') {
        const data = await comparisons.query(
          owner,
          id,
          engineId.parse(args[1]),
          z
            .string()
            .regex(/^0x[\da-f]{1,16}$/i)
            .parse(args[2]),
          z
            .array(z.enum(['instructions', 'graph', 'decompile', 'ir']))
            .min(1)
            .max(4)
            .optional()
            .parse(args[3]),
          z.boolean().optional().parse(args[4])
        )
        if (
          data.decompile?.code &&
          engineManager.getSession(data.provenance.sessionId).analysisRevision ===
            data.provenance.analysisRevision
        )
          searchService?.rememberDecompile(data.provenance.sessionId, String(args[2]), {
            code: data.decompile.code
          })
        return data
      }
      if (channel === 'getComparisonExport')
        return comparisonExports.get(owner, id, uuid.parse(args[1]))
      if (channel === 'cancelComparisonExport')
        return comparisonExports.cancel(owner, id, uuid.parse(args[1]))
      const request = z
        .object({
          format: z.enum(['json', 'jsonl', 'csv']),
          scope: z.enum(['queried', 'all']),
          differencesOnly: z.boolean().optional(),
          dimensions: z
            .array(
              z.enum([
                'function',
                'instructions',
                'cfg',
                'pseudocode',
                'ir',
                'missing',
                'unsupported'
              ])
            )
            .max(7)
            .optional()
        })
        .strict()
        .parse(args[1])
      comparisons.get(owner, id)
      const picked = await dialog.showSaveDialog({
        defaultPath: `binary-studio-comparison.${request.format}`,
        filters: [{ name: request.format.toUpperCase(), extensions: [request.format] }]
      })
      if (picked.canceled || !picked.filePath) return null
      return comparisonExports.start(owner, id, picked.filePath, request)
    })
  const settingsPath = join(app.getPath('userData'), 'analysis-engines.json')
  try {
    engineManager.configure(JSON.parse(await readFile(settingsPath, 'utf8')))
  } catch {
    /* Missing or invalid settings use defaults. */
  }
  for (const channel of [
    'detectEngines',
    'getEngineSettings',
    'saveEngineSettings',
    'browseEngineExecutable'
  ] as const)
    ipcMain.handle(`analysis:${channel}`, async (event, value: unknown) => {
      if (!isTrustedRenderer(event)) throw new Error('Untrusted IPC sender')
      if (channel === 'detectEngines') return engineManager.detect()
      if (channel === 'getEngineSettings') return engineManager.getSettings()
      if (channel === 'browseEngineExecutable') {
        const picked = await dialog.showOpenDialog({ properties: ['openFile'] })
        return picked.canceled ? null : (picked.filePaths[0] ?? null)
      }
      const previous = engineManager.getSettings()
      const settings = engineManager.configure(value)
      try {
        await writeFile(`${settingsPath}.tmp`, JSON.stringify(settings, null, 2), { mode: 0o600 })
        await rename(`${settingsPath}.tmp`, settingsPath)
      } catch (cause) {
        engineManager.configure(previous)
        throw cause
      }
      return settings
    })
  electronApp.setAppUserModelId('com.binarystudio.app')
  app.on('browser-window-created', (_, w) => optimizer.watchWindowShortcuts(w))
  const sendCommand =
    (command: string): (() => void) =>
    () => {
      BrowserWindow.getFocusedWindow()?.webContents.send('app:command', command)
    }
  const template: Electron.MenuItemConstructorOptions[] = [
    ...(process.platform === 'darwin'
      ? [{ role: 'appMenu' as const, label: 'Binary Studio' }]
      : []),
    {
      label: 'File',
      submenu: [
        ...[
          'New Project',
          'Open Project',
          'Save Project',
          'Save Project As',
          'Close Project',
          'Recent Projects',
          'Project Properties',
          'Project Settings / Index Management',
          'Import Portable Project',
          'Export Portable Project',
          'Export Project'
        ].map((label, index) => ({
          label,
          click: sendCommand(
            [
              'project-new',
              'project-open',
              'project-save',
              'project-save-as',
              'project-close',
              'project-recent',
              'project-properties',
              'project-settings',
              'project-portable-import',
              'project-portable-export',
              'project-export'
            ][index]!
          )
        })),
        { type: 'separator' as const },
        { label: 'Open Binary…', accelerator: 'CmdOrCtrl+O', click: sendCommand('open') },
        { label: 'Close Binary', accelerator: 'CmdOrCtrl+W', click: sendCommand('close') },
        { type: 'separator' },
        { label: 'Analysis Engines…', click: sendCommand('engine-settings') },
        ...(process.platform === 'darwin' ? [] : [{ role: 'quit' as const }])
      ]
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' }
      ]
    },
    {
      label: 'View',
      submenu: [
        { label: 'Disassembly', click: sendCommand('view:disassembly') },
        { label: 'Control Flow Graph', click: sendCommand('view:graph') },
        { label: 'Function Call Graph', click: sendCommand('view:callgraph') },
        { label: 'IR Viewer', click: sendCommand('view:ir') },
        { label: 'Decompiler', click: sendCommand('view:decompiler') },
        { label: 'Hex View', click: sendCommand('view:hex') },
        { label: 'Xrefs', click: sendCommand('view:xrefs') },
        { label: 'Output', click: sendCommand('view:output') },
        { type: 'separator' },
        {
          label: 'Global Search',
          accelerator: 'CmdOrCtrl+Shift+F',
          click: sendCommand('view:search')
        },
        { label: 'Background Tasks', click: sendCommand('view:tasks') },
        { label: 'Reset Layout', click: sendCommand('view:reset') },
        ...(is.dev ? [{ type: 'separator' as const }, { role: 'toggleDevTools' as const }] : [])
      ]
    },
    {
      label: 'Navigate',
      submenu: [
        { label: 'Back', accelerator: 'Alt+Left', click: sendCommand('history:back') },
        { label: 'Forward', accelerator: 'Alt+Right', click: sendCommand('history:forward') },
        { label: 'Go to Address…', accelerator: 'G', click: sendCommand('goto') }
      ]
    },
    {
      label: 'Analysis',
      submenu: [
        { label: 'Compare Engines', click: sendCommand('compare-engines') },
        { label: 'Analyze', accelerator: 'F6', click: sendCommand('analyze') },
        { label: 'Stop Analysis', accelerator: 'Escape', click: sendCommand('stop') },
        { label: 'Bookmark Address', accelerator: 'CmdOrCtrl+D', click: sendCommand('bookmark') }
      ]
    },
    {
      label: 'Tools',
      submenu: [
        {
          label: 'Command Palette…',
          accelerator: 'CmdOrCtrl+Shift+P',
          click: sendCommand('command-palette')
        },
        { type: 'separator' },
        { label: 'Check Engine', click: sendCommand('check-engine') }
      ]
    },
    {
      label: 'Help',
      role: 'help',
      submenu: [
        {
          label: 'About Binary Studio',
          click: () => app.showAboutPanel()
        }
      ]
    }
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
  engineManager.setLogger((sessionId, message) => {
    comparisons.appendLog(sessionId, message)
    const owner = sessionOwners.get(sessionId)
    const window =
      owner === undefined
        ? undefined
        : BrowserWindow.getAllWindows().find((w) => w.webContents.id === owner)
    if (window && !window.isDestroyed() && !window.webContents.isDestroyed())
      window.webContents.send('analysis:log', { sessionId, message })
  })
  const analysisHandler =
    (c: (typeof channels)[number]): Parameters<typeof ipcMain.handle>[1] =>
    async (event, ...args) => {
      if (!isTrustedRenderer(event)) throw new Error('Untrusted IPC sender')
      const senderId = event.sender.id
      validateAnalysisRequest(c as AnalysisChannel, args)
      if (
        typeof args[0] === 'string' &&
        workspaceOwnedSessions.has(args[0]) &&
        ['analyzeBinary', 'closeBinary', 'cancelAnalysis'].includes(c)
      )
        throw Error('Workspace mutations require an explicit binary context')
      if (c !== 'checkEngine' && c !== 'openBinary') {
        const sessions = ownedSessions.get(senderId)
        if (typeof args[0] !== 'string' || !sessions?.has(args[0]))
          throw new Error('Analysis session does not belong to this window')
      }
      const backend =
        c === 'checkEngine' && args[0]
          ? engineManager.registry.get(args[0])
          : engineManager.backend(
              c === 'checkEngine' || c === 'openBinary' ? undefined : String(args[0])
            )
      const handler = c === 'getAnalysisProvenance' ? engineManager.getProvenance : backend[c]
      if (c === 'openBinary' && args[0] === undefined) {
        const result = await dialog.showOpenDialog({ properties: ['openFile'] })
        if (result.canceled || !result.filePaths[0]) throw new Error('File selection cancelled')
        const opened = await engineManager.openBinary(
          result.filePaths[0],
          args[1],
          String(senderId),
          'workbench',
          args[2],
          () => event.sender.isDestroyed()
        )
        if (event.sender.isDestroyed()) {
          await engineManager.closeBinary(opened.sessionId)
          throw new Error('The window closed while the binary was opening')
        }
        ownSession(senderId, opened.sessionId)
        return opened
      }
      if (!['closeBinary', 'cancelAnalysis', 'openBinary', 'checkEngine'].includes(c))
        await engineManager.verifySession(String(args[0]))
      const projectEpoch = projectServices?.manager.epoch(senderId)
      let result: unknown
      const sid = String(args[0]),
        initialRevision =
          c === 'decompileFunction' ? engineManager.getSession(sid).analysisRevision : undefined
      const kind: BackgroundTask['kind'] | undefined =
        c === 'analyzeBinary'
          ? 'Analysis'
          : c === 'getBinaryOverview'
            ? 'Overview'
            : ['getIRPage', 'getIRStatementDetail', 'getIntermediateRepresentation'].includes(c)
              ? 'IR Query'
              : undefined
      const task = kind
        ? backgroundTasks.start(
            sid,
            kind,
            c,
            () => {
              if (c === 'getBinaryOverview') return cancelFileStatistics(sid)
              if (engineManager.leaseCount(sid) > 1)
                throw Error('Cannot terminate a native session retained by Compare')
              return engineManager.backend(sid).cancelAnalysis(sid)
            },
            async () => {
              await engineManager.verifySession(sid)
              const retried =
                c === 'analyzeBinary'
                  ? await engineManager.analyzeBinary(sid, args[1])
                  : await Reflect.apply(handler!, backend, args)
              await engineManager.verifySession(sid)
              return retried
            }
          )
        : undefined
      try {
        if (c === 'getAnalysisProvenance') result = await engineManager.getProvenance(args[0])
        else if (c === 'openBinary')
          result = await engineManager.openBinary(
            args[0],
            args[1],
            String(senderId),
            'workbench',
            args[2],
            () => event.sender.isDestroyed()
          )
        else if (c === 'analyzeBinary') result = await engineManager.analyzeBinary(args[0], args[1])
        else if (c === 'closeBinary' || c === 'cancelAnalysis') {
          cancelFileStatistics(String(args[0]))
          const irCleanup = irExports?.cancelSession(String(args[0]))
          backgroundTasks.close(String(args[0]), false)
          for (const [id, job] of searchJobs)
            if (job.sessionId === String(args[0])) searchJobs.delete(id)
          await searchService?.closeSession(String(args[0]))
          try {
            result = await engineManager.releaseBinary(args[0])
          } finally {
            await irCleanup
          }
        } else if (c === 'getIRPage') {
          if (!backend.getIRPage) throw new UnsupportedCapability(backend.engineId, 'paged IR')
          result = await backend.getIRPage(args[0], args[1], args[2], args[3], args[4], args[5])
        } else result = await Reflect.apply(handler!, backend, args)
        if (
          c === 'decompileFunction' &&
          result &&
          typeof result === 'object' &&
          'code' in result &&
          typeof result.code === 'string' &&
          engineManager.getSession(sid).analysisRevision === initialRevision
        )
          searchService?.rememberDecompile(sid, String(args[1]), { code: result.code })
        if (task) backgroundTasks.finish(task)
      } catch (error) {
        if (task) backgroundTasks.finish(task, error)
        await projectServices?.manager.observeFailure(
          senderId,
          sid,
          c,
          args.slice(1),
          error,
          projectEpoch
        )
        throw error
      } finally {
        if (
          (c === 'closeBinary' || c === 'cancelAnalysis') &&
          typeof args[0] === 'string' &&
          !engineManager.leaseCount(args[0])
        ) {
          forgetSession(senderId, args[0])
          if (!ownedSessions.has(senderId)) projectServices?.manager.releaseAnalysis(senderId)
        }
      }
      if (
        c === 'openBinary' &&
        typeof result === 'object' &&
        result !== null &&
        'sessionId' in result &&
        typeof result.sessionId === 'string'
      ) {
        if (event.sender.isDestroyed()) {
          await engineManager.closeBinary(result.sessionId)
          throw new Error('The window closed while the binary was opening')
        }
        ownSession(senderId, result.sessionId)
      }
      if (!['closeBinary', 'cancelAnalysis', 'openBinary', 'checkEngine'].includes(c))
        await engineManager.verifySession(String(args[0]))
      if (
        typeof args[0] === 'string' &&
        !['openBinary', 'closeBinary', 'cancelAnalysis', 'checkEngine'].includes(c)
      )
        await projectServices?.manager.observe(
          senderId,
          args[0],
          c,
          args.slice(1),
          result,
          projectEpoch
        )
      return result
    }
  for (const c of channels) ipcMain.handle(`analysis:${c}`, analysisHandler(c))
  registerWorkspaceSessionIpc(
    projects,
    workspaceSessions,
    isTrustedRenderer,
    (event, method, args) => Promise.resolve(analysisHandler(method)(event, ...args)),
    {
      closeBinary: (owner, hash) => comparisons.closeBinaryIdentity(String(owner), hash),
      closeProject: (owner) => comparisons.closeWindow(String(owner))
    }
  )
  createWindow()
  app.on('activate', () => {
    if (!BrowserWindow.getAllWindows().length) createWindow()
  })
})
let quitting = false
app.on('before-quit', (event) => {
  if (quitting) return
  event.preventDefault()
  quitting = true
  void (async () => {
    for (const window of BrowserWindow.getAllWindows()) {
      if (
        !window.isDestroyed() &&
        projectServices &&
        !(await projectServices.confirmClose(window.webContents.id))
      ) {
        quitting = false
        return
      }
    }
    cancelAllFileStatistics()
    await Promise.allSettled([
      projectServices?.manager.closeAll(),
      irExports?.closeAll(),
      searchService?.closeAll(),
      engineManager.closeAll()
    ])
    app.quit()
  })().catch((error) => {
    quitting = false
    dialog.showErrorBox('Project close failed', String(error))
  })
})
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
