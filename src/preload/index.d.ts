import type { ElectronAPI } from '@electron-toolkit/preload'
import type { AnalysisApi } from '../shared/types'
declare global {
  interface Window {
    electron: ElectronAPI
    analysis: AnalysisApi
  }
}
