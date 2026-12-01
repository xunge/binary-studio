import { app, shell, BrowserWindow, ipcMain, Menu, dialog, type IpcMainInvokeEvent } from 'electron'
import { join } from 'path'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import icon from '../../resources/icon.png?asset'
import { rizinEngine } from './engines/RizinEngine'
import { GhidraEngine } from './engines/ghidra/GhidraEngine'
import { Radare2Engine } from './engines/radare2/Radare2Engine'
import { EngineManager } from './engines/core/EngineManager'
import { readFile, writeFile, rename } from 'node:fs/promises'
import { validateAnalysisRequest, type AnalysisChannel } from './ipc/validation'
import { releaseSessionsWhenWindowCloses } from './window-session-cleanup'
const engineManager = new EngineManager()
engineManager.register(rizinEngine)
engineManager.register(new Radare2Engine())
engineManager.register(new GhidraEngine())
const channels = [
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
  const sessions = ownedSessions.get(contentsId)
  ownedSessions.delete(contentsId)
  if (sessions) {
    for (const sessionId of sessions) sessionOwners.delete(sessionId)
    void Promise.allSettled([...sessions].map((sessionId) => engineManager.closeBinary(sessionId)))
  }
}
function createWindow(): void {
  const win = new BrowserWindow({
    width: 1600,
    height: 1000,
    minWidth: 1180,
    minHeight: 760,
    backgroundColor: '#14161c',
    show: false,
    ...(process.platform === 'linux' ? { icon } : {}),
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
    {
      label: 'File',
      submenu: [
        { label: 'Open Binary…', accelerator: 'CmdOrCtrl+O', click: sendCommand('open') },
        { label: 'Close Binary', accelerator: 'CmdOrCtrl+W', click: sendCommand('close') },
        { type: 'separator' },
        { label: 'Analysis Engines…', click: sendCommand('engine-settings') },
        { role: 'quit' }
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
        { label: 'Decompiler', click: sendCommand('view:decompiler') },
        { label: 'Hex View', click: sendCommand('view:hex') },
        { label: 'Xrefs', click: sendCommand('view:xrefs') },
        { label: 'Output', click: sendCommand('view:output') },
        { type: 'separator' },
        { label: 'Reset Layout', click: sendCommand('view:reset') }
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
    { label: 'Help', submenu: [{ role: 'about' }] }
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
  engineManager.setLogger((sessionId, message) => {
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
        const opened = await engineManager.openBinary(result.filePaths[0], args[1])
        if (event.sender.isDestroyed()) {
          await engineManager.closeBinary(opened.sessionId)
          throw new Error('The window closed while the binary was opening')
        }
        ownSession(event.sender.id, opened.sessionId)
        return opened
      }
      let result: unknown
      try {
        if (c === 'getAnalysisProvenance') result = await engineManager.getProvenance(args[0])
        else if (c === 'openBinary') result = await engineManager.openBinary(args[0], args[1])
        else if (c === 'analyzeBinary') result = await engineManager.analyzeBinary(args[0], args[1])
        else if (c === 'closeBinary' || c === 'cancelAnalysis')
          result = await engineManager.closeBinary(args[0])
        else result = await Reflect.apply(handler, backend, args)
      } finally {
        if ((c === 'closeBinary' || c === 'cancelAnalysis') && typeof args[0] === 'string')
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
