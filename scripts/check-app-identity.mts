import { app, BrowserWindow, Menu, nativeImage } from 'electron'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { defaultEngineSettings } from '../src/shared/engines.ts'

const profile = mkdtempSync(join(tmpdir(), 'binary-studio-identity-gui-'))
const settings = defaultEngineSettings()
settings.engines.rizin.queryTimeoutMs = 43210
writeFileSync(join(profile, 'analysis-engines.json'), JSON.stringify(settings))
app.setPath('userData', profile)
let dockIconSet = false
if (app.dock) {
  const setIcon = app.dock.setIcon.bind(app.dock)
  app.dock.setIcon = (image): void => {
    const actual = typeof image === 'string' ? nativeImage.createFromPath(image) : image
    const expected = nativeImage.createFromBuffer(readFileSync(resolve('resources/icon.png')))
    assert.deepEqual(actual.toBitmap(), expected.toBitmap())
    dockIconSet = true
    setIcon(image)
  }
}
const deadline = setTimeout(() => app.exit(1), 30000)
app.on('quit', () => {
  clearTimeout(deadline)
  rmSync(profile, { recursive: true, force: true })
})
app.once('browser-window-created', (_, window) => {
  window.webContents.once('did-finish-load', async () => {
    try {
      assert.equal(app.getName(), 'Binary Studio')
      assert.equal(app.isPackaged, false)
      if (process.env.ELECTRON_RENDERER_URL)
        assert.equal(
          new URL(window.webContents.getURL()).origin,
          new URL(process.env.ELECTRON_RENDERER_URL).origin
        )
      assert.equal(app.getPath('userData'), profile)
      assert.equal(app.getPath('sessionData'), profile)
      const loadedSettings: unknown = await window.webContents.executeJavaScript(
        'window.analysis.getEngineSettings()'
      )
      assert.deepEqual(loadedSettings, settings)
      assert.equal(window.getTitle(), 'Binary Studio')
      assert.equal(await window.webContents.executeJavaScript('document.title'), 'Binary Studio')
      const menu = Menu.getApplicationMenu()!
      if (process.platform === 'darwin') {
        assert.equal(menu.items[0]?.role, 'appmenu')
        assert.equal(menu.items[0]?.label, 'Binary Studio')
        const items = menu.items[0]!.submenu!.items
        for (const role of ['about', 'hide', 'quit']) {
          assert.equal(
            items.find((item) => item.role === role)?.label,
            `${role === 'about' ? 'About' : role === 'hide' ? 'Hide' : 'Quit'} Binary Studio`
          )
        }
        assert.ok(dockIconSet)
      }
      for (const label of ['File', 'Edit', 'View', 'Navigate', 'Analysis', 'Tools', 'Help'])
        assert.ok(
          menu.items.some((item) => item.label === label),
          label
        )
      assert.ok('getLastWebPreferences' in window.webContents)
      assert.ok(typeof window.webContents.getLastWebPreferences === 'function')
      const preferences: unknown = window.webContents.getLastWebPreferences()
      assert.ok(preferences && typeof preferences === 'object')
      assert.ok('contextIsolation' in preferences)
      assert.ok('nodeIntegration' in preferences)
      assert.ok('sandbox' in preferences)
      assert.equal(preferences.contextIsolation, true)
      assert.equal(preferences.nodeIntegration, false)
      assert.equal(preferences.sandbox, true)
      assert.equal(BrowserWindow.getAllWindows().length, 1)
      assert.ok(
        menu.items
          .find((item) => item.label === 'View')
          ?.submenu?.items.some((item) => item.role?.toLowerCase() === 'toggledevtools')
      )
      await new Promise<void>((resolve) => {
        window.webContents.once('devtools-opened', resolve)
        window.webContents.openDevTools({ mode: 'detach' })
      })
      assert.ok(window.webContents.isDevToolsOpened())
      window.webContents.closeDevTools()
      app.showAboutPanel()
      console.log(
        JSON.stringify({
          appName: app.getName(),
          title: window.getTitle(),
          menu: menu.items.map((item) => item.label),
          dockIconSet,
          profilePreserved: true,
          engineSettingsPreserved: true,
          devToolsOpened: true,
          execPath: process.execPath,
          isPackaged: app.isPackaged,
          renderer: window.webContents.getURL()
        })
      )
      app.quit()
    } catch (error) {
      console.error(error)
      app.exit(1)
    }
  })
})
await import(pathToFileURL(resolve('out/main/index.js')).href)
