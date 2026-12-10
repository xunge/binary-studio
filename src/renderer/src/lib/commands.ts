export interface PaletteCommand {
  id: string
  label: string
  keywords: string
  group: string
  shortcut?: string
  requiresBinary?: boolean
}

export const paletteCommands: PaletteCommand[] = [
  ...[
    ['project-new', 'New Project'],
    ['project-open', 'Open Project'],
    ['project-open-readonly', 'Open Project Read Only'],
    ['project-save', 'Save Project'],
    ['project-save-as', 'Save Project As'],
    ['project-close', 'Close Project'],
    ['project-recent', 'Recent Projects'],
    ['project-properties', 'Project Properties'],
    ['project-settings', 'Project Settings / Index Management'],
    ['project-portable-import', 'Import Portable Project'],
    ['project-portable-export', 'Export Portable Project'],
    ['project-export', 'Export Project']
  ].map(([id, label]) => ({
    id: id!,
    label: label!,
    keywords: 'bstudio workspace database',
    group: 'Project'
  })),
  {
    id: 'view-linear',
    label: 'Show Linear Disassembly',
    keywords: 'assembly address range defined bytes',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-search',
    label: 'Show Global Search',
    keywords: 'find bytes strings symbols mnemonic',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-tasks',
    label: 'Show Background Tasks',
    keywords: 'progress cancel retry overview indexing export',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'compare-engines',
    label: 'Compare Engines',
    keywords: 'rizin radare2 ghidra angr analysis diff',
    group: 'Analysis',
    requiresBinary: true
  },
  {
    id: 'view-ir',
    label: 'Show IR Viewer',
    keywords: 'esil pcode intermediate representation',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'open-binary',
    label: 'Open Binary',
    keywords: 'file load import',
    group: 'File',
    shortcut: '⌘O'
  },
  {
    id: 'close-binary',
    label: 'Close Binary',
    keywords: 'file unload',
    group: 'File',
    requiresBinary: true
  },
  {
    id: 'analyze-full',
    label: 'Analyze Full',
    keywords: 'analysis complete aaa',
    group: 'Analysis',
    requiresBinary: true
  },
  {
    id: 'analyze-fast',
    label: 'Analyze Fast',
    keywords: 'analysis quick aa',
    group: 'Analysis',
    requiresBinary: true
  },
  {
    id: 'stop-analysis',
    label: 'Stop Analysis',
    keywords: 'cancel abort',
    group: 'Analysis',
    requiresBinary: true
  },
  {
    id: 'go-to-address',
    label: 'Go to Address',
    keywords: 'navigate jump offset',
    group: 'Navigate',
    shortcut: 'G',
    requiresBinary: true
  },
  {
    id: 'add-bookmark',
    label: 'Bookmark Current Address',
    keywords: 'save location',
    group: 'Navigate',
    shortcut: '⌘D',
    requiresBinary: true
  },
  {
    id: 'bookmark-note',
    label: 'Edit Bookmark Note',
    keywords: 'annotate bookmark',
    group: 'Navigate',
    requiresBinary: true
  },
  {
    id: 'rename-function',
    label: 'Rename Selected Function',
    keywords: 'symbol name',
    group: 'Annotations',
    requiresBinary: true
  },
  {
    id: 'comment-function',
    label: 'Edit Function Comment',
    keywords: 'annotate description',
    group: 'Annotations',
    requiresBinary: true
  },
  {
    id: 'comment-instruction',
    label: 'Edit Instruction Comment',
    keywords: 'annotate disassembly',
    group: 'Annotations',
    requiresBinary: true
  },
  {
    id: 'view-disassembly',
    label: 'Show Disassembly',
    keywords: 'assembly code',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-graph',
    label: 'Show Control Flow Graph',
    keywords: 'cfg basic blocks',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-callgraph',
    label: 'Show Function Call Graph',
    keywords: 'call caller callee relationships',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-decompiler',
    label: 'Show Decompiler',
    keywords: 'pseudocode ghidra',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-hex',
    label: 'Show Hex View',
    keywords: 'bytes',
    group: 'Views',
    requiresBinary: true
  },
  {
    id: 'view-xrefs',
    label: 'Show Cross References',
    keywords: 'xrefs references',
    group: 'Views',
    requiresBinary: true
  },
  { id: 'view-output', label: 'Show Output', keywords: 'logs', group: 'Views' },
  {
    id: 'reset-layout',
    label: 'Reset Workspace Layout',
    keywords: 'panels dockview',
    group: 'Views'
  }
]

export function searchCommands(query: string, hasBinary = true): PaletteCommand[] {
  const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean)
  return paletteCommands.filter((command) => {
    if (!hasBinary && command.requiresBinary) return false
    const text = `${command.label} ${command.keywords} ${command.group}`.toLowerCase()
    return terms.every((term) => text.includes(term))
  })
}
