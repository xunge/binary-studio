import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { prepareMacRuntime } from '../../scripts/macos-runtime.mts'

const require = createRequire(import.meta.url)
const digest = async (path: string): Promise<string> =>
  createHash('sha256')
    .update(await readFile(path))
    .digest('hex')
const plistValue = (bundle: string, key: string): string =>
  execFileSync(
    '/usr/libexec/PlistBuddy',
    ['-c', `Print :${key}`, join(bundle, 'Contents/Info.plist')],
    { encoding: 'utf8' }
  ).trim()

test(
  'isolated macOS runtime is branded, signed, cached and recoverable without mutating Electron',
  { skip: process.platform !== 'darwin' ? 'macOS-only runtime/signature validation' : false },
  async () => {
    const cacheRoot = await mkdtemp(join(tmpdir(), 'binary-studio-runtime-'))
    const original = resolve(dirname(require('electron')), '../Info.plist')
    const originalHash = await digest(original)
    try {
      const concurrent = await Promise.all([
        prepareMacRuntime({ cacheRoot }),
        prepareMacRuntime({ cacheRoot })
      ])
      for (const candidate of concurrent)
        execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', candidate.bundle])
      const runtime = await prepareMacRuntime({ cacheRoot })
      assert.ok(concurrent.some((candidate) => candidate.executable === runtime.executable))
      assert.equal(plistValue(runtime.bundle, 'CFBundleName'), 'Binary Studio')
      assert.equal(plistValue(runtime.bundle, 'CFBundleDisplayName'), 'Binary Studio')
      assert.equal(plistValue(runtime.bundle, 'CFBundleIdentifier'), 'com.binarystudio.app.dev')
      assert.equal(plistValue(runtime.bundle, 'CFBundleExecutable'), 'Electron')
      assert.equal(plistValue(runtime.bundle, 'CFBundleIconFile'), 'icon.icns')
      assert.equal(
        await digest(join(runtime.bundle, 'Contents/Resources/icon.icns')),
        await digest(resolve('build/icon.icns'))
      )
      execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', runtime.bundle])
      const before = (await stat(runtime.executable)).mtimeMs
      const cached = await prepareMacRuntime({ cacheRoot })
      assert.equal(cached.executable, runtime.executable)
      assert.equal((await stat(cached.executable)).mtimeMs, before)
      execFileSync('/usr/libexec/PlistBuddy', [
        '-c',
        'Set :CFBundleName Corrupted',
        join(runtime.bundle, 'Contents/Info.plist')
      ])
      const restored = await prepareMacRuntime({ cacheRoot })
      assert.equal(plistValue(restored.bundle, 'CFBundleName'), 'Binary Studio')
      execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', restored.bundle])
      assert.equal(await digest(original), originalHash)
    } finally {
      await rm(cacheRoot, { recursive: true, force: true })
    }
  }
)
