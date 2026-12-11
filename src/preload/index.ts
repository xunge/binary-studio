import { contextBridge, ipcRenderer, webUtils } from 'electron'
import type { AnalysisApi } from '../shared/types'
const methods = [
  'projectSearchStart',
  'projectSearchPage',
  'projectSearchCancel',
  'projectDependencies',
  'projectDependenciesCancel',
  'projectResolveImport',
  'projectAddBinaries',
  'projectCheckBinary',
  'projectRelocateBinary',
  'projectRenameBinary',
  'projectRemoveImpact',
  'projectRemoveBinary',
  'projectSetTabs',
  'projectSetBinaryWorkspace',
  'projectSetNotes',
  'projectBinaryRuns',
  'projectClearBinaryCache',
  'workspaceOpen',
  'workspaceActivate',
  'workspaceQuery',
  'workspaceReanalyze',
  'workspaceCloseSession',
  'workspaceCloseBinary',
  'workspaceCloseProject',
  'workspaceSessions',
  'projectIndexStatus',
  'projectIndexStart',
  'projectIndexGet',
  'projectIndexCancel',
  'projectTasks',
  'projectTaskCancel',
  'projectTaskRetry',
  'projectArchiveExport',
  'projectArchivePreview',
  'projectArchiveCancelPreview',
  'projectArchiveImport',
  'projectArchiveGet',
  'projectArchiveCancel',
  'projectResources',
  'projectResourcePreview',
  'projectResourceClean',
  'projectExportStart',
  'projectExportGet',
  'projectExportCancel',
  'projectSnapshot',
  'projectSnapshotGet',
  'projectSnapshotCancel',
  'projectCreate',
  'projectOpen',
  'projectSave',
  'projectSaveAs',
  'projectClose',
  'projectGet',
  'projectUpdate',
  'projectRecover',
  'projectRelocate',
  'projectRecent',
  'projectRead',
  'projectSearch',
  'projectExport',
  'projectClearCache',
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
api.onProjectPrepareClose = (listener): (() => void) => {
  const received = (_event: Electron.IpcRendererEvent, id: string): void => {
    if (typeof id !== 'string') return
    void listener().then(
      () => ipcRenderer.send('project:prepared', id, null),
      (error) => ipcRenderer.send('project:prepared', id, String(error))
    )
  }
  ipcRenderer.on('project:prepare-close', received)
  return () => ipcRenderer.removeListener('project:prepare-close', received)
}
contextBridge.exposeInMainWorld('analysis', api)
