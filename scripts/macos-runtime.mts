import { createHash, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, readlink, rename, rm, stat, symlink } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
const project = fileURLToPath(new URL('../', import.meta.url))
const plistBuddy = '/usr/libexec/PlistBuddy'
const codesign = '/usr/bin/codesign'

function run(command: string, args: string[]): string {
  return execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}
function verify(bundle: string): boolean {
  try {
    run(codesign, ['--verify', '--deep', '--strict', bundle])
    return true
  } catch {
    return false
  }
}

/** A disposable, project-local runtime. The installed Electron.app is read-only. */
export async function prepareMacRuntime({ cacheRoot }: { cacheRoot?: string } = {}): Promise<{
  bundle: string
  executable: string
}> {
  if (process.platform !== 'darwin') throw new Error('The branded runtime requires macOS.')
  const electronModule = dirname(require.resolve('electron'))
  const executable = join(
    electronModule,
    'dist',
    (await readFile(join(electronModule, 'path.txt'), 'utf8')).trim()
  )
  const source = resolve(dirname(executable), '../..')
  const info = join(source, 'Contents/Info.plist')
  const icon = join(project, 'build/icon.icns')
  const framework = await stat(
    join(source, 'Contents/Frameworks/Electron Framework.framework/Electron Framework')
  )
  const hash = createHash('sha256')
  for (const path of [fileURLToPath(import.meta.url), info, icon, executable])
    hash.update(await readFile(path))
  hash.update(JSON.stringify([source, process.arch, framework.size, framework.mtimeMs]))
  const fingerprint = hash.digest('hex').slice(0, 20)
  const cache = cacheRoot ?? join(project, 'node_modules/.cache/binary-studio-macos')
  const directory = join(cache, fingerprint)
  const current = join(directory, 'current')
  const resultFor = (root: string): { bundle: string; executable: string } => {
    const bundle = join(root, 'Binary Studio.app')
    // Keep this basename: Electron uses it to determine app.isPackaged. Renaming
    // the executable would break dev resource resolution, renderer HMR and devtools.
    return { bundle, executable: join(bundle, 'Contents/MacOS/Electron') }
  }
  try {
    const target = await readlink(current)
    if (basename(target) === target && target.startsWith('runtime-')) {
      const cached = resultFor(join(directory, target))
      if (verify(cached.bundle)) return cached
    }
  } catch {
    // A missing/corrupt pointer is repaired by publishing a new complete runtime.
  }
  await mkdir(directory, { recursive: true })
  const staging = await mkdtemp(join(directory, 'runtime-'))
  const result = resultFor(staging)
  const stagedBundle = result.bundle
  const pointer = join(directory, `.current-${randomUUID()}`)
  let published = false
  try {
    // Preserve framework-relative symlinks; never point the copy into node_modules/electron.
    await cp(source, stagedBundle, {
      recursive: true,
      verbatimSymlinks: true,
      preserveTimestamps: true
    })
    const stagedInfo = join(stagedBundle, 'Contents/Info.plist')
    const values = {
      CFBundleName: 'Binary Studio',
      CFBundleDisplayName: 'Binary Studio',
      CFBundleIdentifier: 'com.binarystudio.app.dev',
      CFBundleExecutable: 'Electron',
      CFBundleIconFile: 'icon.icns',
      LSApplicationCategoryType: 'public.app-category.developer-tools'
    }
    for (const [key, value] of Object.entries(values))
      run(plistBuddy, ['-c', `Set :${key} ${value}`, stagedInfo])
    await cp(icon, join(stagedBundle, 'Contents/Resources/icon.icns'))
    // Re-seal the COPY after changing plist and icon. No identity download,
    // sudo, signing certificate, hardened-runtime change or original-bundle mutation.
    run(codesign, [
      '--force',
      '--deep',
      '--sign',
      '-',
      '--preserve-metadata=entitlements,flags,runtime',
      stagedBundle
    ])
    run(codesign, ['--verify', '--deep', '--strict', stagedBundle])
    // Publish only the pointer atomically. Concurrent preparations never remove,
    // replace or rename a bundle that another Electron process may already use.
    await symlink(basename(staging), pointer)
    await rename(pointer, current)
    published = true
    return result
  } finally {
    await rm(pointer, { force: true })
    if (!published) await rm(staging, { recursive: true, force: true })
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    console.log(JSON.stringify(await prepareMacRuntime(), null, 2))
  } catch (error) {
    console.error('Unable to prepare the isolated macOS runtime:', error)
    process.exitCode = 1
  }
}
