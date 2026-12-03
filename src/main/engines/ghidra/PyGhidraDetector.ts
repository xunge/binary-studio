import { access } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { EngineConfiguration } from '../../../shared/engines.ts'
/** An explicit interpreter is authoritative; never silently use another environment. */
export async function findPyGhidraPython(config: EngineConfiguration): Promise<string> {
  const path =
    config.pythonPath ||
    process.env.BINARY_STUDIO_PYGHIDRA_PYTHON ||
    join(
      homedir(),
      '.binary-studio/engines/pyghidra',
      process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python'
    )
  try {
    await access(path)
  } catch {
    throw new Error(`Not Installed: PyGhidra Python interpreter not found: ${path}`)
  }
  return path
}
