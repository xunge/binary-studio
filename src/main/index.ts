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
const comparisons = new MultiEngineAnalysis(engineManager, (owner, id) =>
  ownSession(Number(owner), id)
)
const comparisonExports = new ComparisonExport(comparisons, engineManager)
const channels = [
  'getIRPage',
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
const ownedSessions = new Map<number, Set<string>>()
const sessionOwners = new Map<string, number>()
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
  void engineManager.cancelPending(String(contentsId), 'workbench')
  comparisonExports.cancelWindow(String(contentsId))
  void comparisons.closeWindow(String(contentsId))
  const sessions = ownedSessions.get(contentsId)
  ownedSessions.delete(contentsId)
  if (sessions) {
    for (const sessionId of sessions) sessionOwners.delete(sessionId)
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
app.whenReady().then(async () => {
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
      if (channel === 'queryComparison')
        return comparisons.query(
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
  for (const c of channels)
    ipcMain.handle(`analysis:${c}`, async (event, ...args) => {
      if (!isTrustedRenderer(event)) throw new Error('Untrusted IPC sender')
      validateAnalysisRequest(c as AnalysisChannel, args)
      if (c !== 'checkEngine' && c !== 'openBinary') {
        const sessions = ownedSessions.get(event.sender.id)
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
          String(event.sender.id),
          'workbench',
          args[2],
          () => event.sender.isDestroyed()
        )
        if (event.sender.isDestroyed()) {
          await engineManager.closeBinary(opened.sessionId)
          throw new Error('The window closed while the binary was opening')
        }
        ownSession(event.sender.id, opened.sessionId)
        return opened
      }
      if (!['closeBinary', 'cancelAnalysis', 'openBinary', 'checkEngine'].includes(c))
        await engineManager.verifySession(String(args[0]))
      let result: unknown
      try {
        if (c === 'getAnalysisProvenance') result = await engineManager.getProvenance(args[0])
        else if (c === 'openBinary')
          result = await engineManager.openBinary(
            args[0],
            args[1],
            String(event.sender.id),
            'workbench',
            args[2],
            () => event.sender.isDestroyed()
          )
        else if (c === 'analyzeBinary') result = await engineManager.analyzeBinary(args[0], args[1])
        else if (c === 'closeBinary' || c === 'cancelAnalysis')
          result = await engineManager.releaseBinary(args[0])
        else if (c === 'getIRPage') {
          if (!backend.getIRPage) throw new UnsupportedCapability(backend.engineId, 'paged VEX/AIL')
          result = await backend.getIRPage(args[0], args[1], args[2], args[3], args[4])
        } else result = await Reflect.apply(handler!, backend, args)
      } finally {
        if (
          (c === 'closeBinary' || c === 'cancelAnalysis') &&
          typeof args[0] === 'string' &&
          !engineManager.leaseCount(args[0])
        )
          forgetSession(event.sender.id, args[0])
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
        ownSession(event.sender.id, result.sessionId)
      }
      if (!['closeBinary', 'cancelAnalysis', 'openBinary', 'checkEngine'].includes(c))
        await engineManager.verifySession(String(args[0]))
      return result
    })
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
  void engineManager.closeAll().finally(() => app.quit())
})
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
