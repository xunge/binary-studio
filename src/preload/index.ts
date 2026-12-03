import { contextBridge, ipcRenderer, webUtils } from 'electron'
import type { AnalysisApi } from '../shared/types'
const methods = [
  'getBackgroundTasks',
  'cancelBackgroundTask',
  'retryBackgroundTask',
  'getLinearPage',
  'cancelLinearPage',
  'startSearch',
  'getSearchPage',
  'cancelSearch',
  'startCIndex',
  'getCIndex',
  'cancelCIndex',
  'getIRPage',
  'getIRStatementDetail',
  'createComparison',
  'getComparison',
  'cancelComparisonTask',
  'retryComparisonTask',
  'closeComparison',
  'queryComparison',
  'exportComparison',
  'getComparisonExport',
  'cancelComparisonExport',
  'saveAnalysisData',
  'getIntermediateRepresentation',
  'getAnalysisProvenance',
  'checkEngine',
  'detectEngines',
  'getEngineSettings',
  'saveEngineSettings',
  'browseEngineExecutable',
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
const api: AnalysisApi = Object.fromEntries(
  methods.map((name) => [
    name,
    (...args: unknown[]) => ipcRenderer.invoke(`analysis:${name}`, ...args)
  ])
) as unknown as AnalysisApi
api.exportFunctionIR = (id, address, language, filter) =>
  ipcRenderer.invoke('ir:export-function', id, address, language, filter)
api.getDroppedFilePath = (file): string => webUtils.getPathForFile(file)
api.onLog = (callback): (() => void) => {
  const listener = (
    _: Electron.IpcRendererEvent,
    event: { sessionId: string; message: string }
  ): void => callback(event)
  ipcRenderer.on('analysis:log', listener)
  return () => ipcRenderer.removeListener('analysis:log', listener)
}
api.onAppCommand = (callback): (() => void) => {
  const listener = (_: Electron.IpcRendererEvent, command: string): void => callback(command)
  ipcRenderer.on('app:command', listener)
  return () => ipcRenderer.removeListener('app:command', listener)
}
contextBridge.exposeInMainWorld('analysis', api)
