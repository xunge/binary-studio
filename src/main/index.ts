import { app, shell, BrowserWindow, ipcMain, Menu, dialog } from 'electron'
import { join } from 'path'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import icon from '../../resources/icon.png?asset'
import { rizinEngine } from './engines/RizinEngine'
import { validateAnalysisRequest, type AnalysisChannel } from './ipc/validation'
const channels = [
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
  'getXrefsTo',
  'getXrefsFrom',
  'getHexBytes',
  'decompileFunction'
] as const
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
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url)
    return { action: 'deny' }
  })
  if (is.dev && process.env.ELECTRON_RENDERER_URL) win.loadURL(process.env.ELECTRON_RENDERER_URL)
  else win.loadFile(join(__dirname, '../renderer/index.html'))
}
app.whenReady().then(() => {
  electronApp.setAppUserModelId('com.binary.studio')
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
  rizinEngine.setLogger((sessionId, message) =>
    BrowserWindow.getAllWindows().forEach((w) =>
      w.webContents.send('analysis:log', { sessionId, message })
    )
  )
  for (const c of channels)
    ipcMain.handle(`analysis:${c}`, async (_, ...args) => {
      validateAnalysisRequest(c as AnalysisChannel, args)
      const handler = rizinEngine[c]
      if (c === 'openBinary' && args[0] === undefined) {
        const result = await dialog.showOpenDialog({ properties: ['openFile'] })
        if (result.canceled || !result.filePaths[0]) throw new Error('File selection cancelled')
        return rizinEngine.openBinary(result.filePaths[0])
      }
      return Reflect.apply(handler, rizinEngine, args) as Promise<unknown>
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
  void rizinEngine.closeAll().finally(() => app.quit())
})
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
