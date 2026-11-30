import { app, shell, BrowserWindow, ipcMain, Menu } from 'electron'
import { join } from 'path'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import icon from '../../resources/icon.png?asset'
import { rizinEngine } from './engines/RizinEngine'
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
    width: 1440,
    height: 920,
    minWidth: 1000,
    minHeight: 640,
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
  const template: Electron.MenuItemConstructorOptions[] = [
    'File',
    'Edit',
    'View',
    'Navigate',
    'Analysis',
    'Tools',
    'Help'
  ].map((label) => ({ label, submenu: [{ label: `${label} menu`, enabled: false }] }))
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
  rizinEngine.setLogger((sessionId, message) =>
    BrowserWindow.getAllWindows().forEach((w) =>
      w.webContents.send('analysis:log', { sessionId, message })
    )
  )
  for (const c of channels)
    ipcMain.handle(`analysis:${c}`, async (_, ...args) => {
      if (
        c === 'openBinary' &&
        args[0] !== undefined &&
        (typeof args[0] !== 'string' || args[0].length > 4096)
      )
        throw new Error('Invalid file path')
      if (c !== 'openBinary' && c !== 'checkEngine' && !/^[\w-]{36}$/.test(String(args[0])))
        throw new Error('Invalid session ID')
      if (
        [
          'getDisassembly',
          'getBasicBlocks',
          'getControlFlowGraph',
          'getXrefsTo',
          'getXrefsFrom',
          'getHexBytes',
          'decompileFunction'
        ].includes(c) &&
        !/^0x[0-9a-f]+$/i.test(String(args[1]))
      )
        throw new Error('Invalid address')
      return (rizinEngine as any)[c](...args)
    })
  createWindow()
  app.on('activate', () => {
    if (!BrowserWindow.getAllWindows().length) createWindow()
  })
})
app.on('before-quit', () => rizinEngine.closeAll())
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
