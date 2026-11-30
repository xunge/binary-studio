import { contextBridge, ipcRenderer } from 'electron'
import type { AnalysisApi } from '../shared/types'
const methods = [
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
const api: AnalysisApi = Object.fromEntries(
  methods.map((name) => [
    name,
    (...args: unknown[]) => ipcRenderer.invoke(`analysis:${name}`, ...args)
  ])
) as unknown as AnalysisApi
api.onLog = (callback) => {
  const listener = (_: Electron.IpcRendererEvent, event: { sessionId: string; message: string }) =>
    callback(event)
  ipcRenderer.on('analysis:log', listener)
  return () => ipcRenderer.removeListener('analysis:log', listener)
}
contextBridge.exposeInMainWorld('analysis', api)
