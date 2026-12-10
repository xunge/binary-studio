// Synthetic database payload. No binary is executed and no engine result is claimed.
export function payload(revision = 0): { [key: string]: unknown } {
  return {
    id: 'crash-project',
    name: `Synthetic crash fixture ${revision}`,
    revision,
    binaries: [{ id: 'binary', sha256: 'a'.repeat(64) }],
    runs: [
      {
        id: 'run',
        binaryId: 'binary',
        functions: [
          {
            name: `fixture_${revision}`,
            address: '0xffffffffffffffff',
            ranges: [{ start: '0xfffffffffffffff0', end: '0xffffffffffffffff' }]
          }
        ],
        cache: [
          {
            id: 'ir',
            method: 'getIntermediateRepresentation',
            status: 'available',
            value: { text: `synthetic IR ${revision}` }
          },
          {
            id: 'decompile',
            method: 'decompileFunction',
            status: 'available',
            value: { code: `return ${revision};` }
          }
        ]
      }
    ],
    annotations: [
      {
        id: 'note',
        binaryId: 'binary',
        kind: 'bookmark',
        address: '0xffffffffffffffff',
        content: `known note ${revision}`
      }
    ],
    comparisons: [
      { id: 'comparison', matches: [{ address: '0xffffffffffffffff', status: 'Exact Match' }] }
    ],
    workspace: {
      navigationHistory: [{ address: '0xffffffffffffffff' }],
      layout: `known layout ${revision}`
    }
  }
}
