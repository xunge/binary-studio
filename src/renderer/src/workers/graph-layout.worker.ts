import ELK from 'elkjs/lib/elk.bundled.js'
const elk = new ELK()
self.onmessage = async (
  event: MessageEvent<{
    id: number
    nodes: { id: string; width: number; height: number }[]
    edges: { id: string; sources: string[]; targets: string[] }[]
  }>
): Promise<void> => {
  const { id, nodes, edges } = event.data
  try {
    const layout = await elk.layout({
      id: 'root',
      layoutOptions: {
        'elk.algorithm': 'layered',
        'elk.direction': 'DOWN',
        'elk.edgeRouting': 'ORTHOGONAL',
        'elk.spacing.nodeNode': '36',
        'elk.layered.spacing.nodeNodeBetweenLayers': '56'
      },
      children: nodes,
      edges
    })
    self.postMessage({
      id,
      nodes: layout.children?.map((node) => ({ id: node.id, x: node.x ?? 0, y: node.y ?? 0 })) ?? []
    })
  } catch (error) {
    self.postMessage({ id, error: String(error) })
  }
}
