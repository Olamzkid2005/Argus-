export interface DataContract {
  consumes: string[]
  provides: string[]
}

export interface PipelineStep {
  tool: string
  capabilities: string[]
  contracts: DataContract
  satisfied: boolean
}

export interface PipelineResult {
  steps: PipelineStep[]
  gaps: string[]
  circular: boolean
}

export function resolvePipeline(
  tools: Array<{
    name: string
    capabilities: string[]
    consumes?: string[]
    provides?: string[]
  }>,
  initialData: string[] = ["target"],
): PipelineResult {
  const available = new Set(initialData)
  const remaining = [...tools]
  const ordered: PipelineStep[] = []
  const gaps = new Set<string>()

  let prevSize = -1
  let circular = false

  while (remaining.length > 0 && remaining.length !== prevSize) {
    prevSize = remaining.length

    for (let i = remaining.length - 1; i >= 0; i--) {
      const tool = remaining[i]
      const consumes = tool.consumes ?? []

      const unsatisfied = consumes.filter(c => !available.has(c))
      if (unsatisfied.length === 0) {
        const provides = tool.provides ?? []
        for (const p of provides) {
          available.add(p)
        }

        ordered.push({
          tool: tool.name,
          capabilities: tool.capabilities,
          contracts: { consumes, provides },
          satisfied: true,
        })

        remaining.splice(i, 1)
      }
    }
  }

  for (const tool of remaining) {
    const consumes = tool.consumes ?? []
    const unsatisfied = consumes.filter(c => !available.has(c))
    for (const g of unsatisfied) {
      gaps.add(g)
    }

    ordered.push({
      tool: tool.name,
      capabilities: tool.capabilities,
      contracts: { consumes, provides: tool.provides ?? [] },
      satisfied: false,
    })
  }

  // `circular` means a genuine dependency cycle among the remaining tools,
  // not merely "stalled". A stall with only missing external prerequisites
  // is a gap (reported in `gaps`), not a cycle.
  if (remaining.length > 0) {
    circular = hasDependencyCycle(remaining, available)
  }

  return {
    steps: ordered,
    gaps: [...gaps],
    circular,
  }
}

/**
 * True cycle detection over the unorderable tool subgraph: edge
 * consumer -> provider when the consumer needs a signal some remaining tool
 * provides (and it is not already available). A cycle here means the tools
 * mutually block each other; anything else is a missing external input.
 */
function hasDependencyCycle(
  tools: Array<{ name: string; consumes?: string[]; provides?: string[] }>,
  available: Set<string>,
): boolean {
  const byName = new Map(tools.map((t) => [t.name, t]))
  const providersOf = new Map<string, string[]>()
  for (const t of tools) {
    for (const p of t.provides ?? []) {
      const list = providersOf.get(p) ?? []
      list.push(t.name)
      providersOf.set(p, list)
    }
  }
  const WHITE = 0
  const GRAY = 1
  const BLACK = 2
  const color = new Map<string, number>()
  const visit = (name: string): boolean => {
    color.set(name, GRAY)
    const tool = byName.get(name)
    for (const need of tool?.consumes ?? []) {
      if (available.has(need)) continue
      for (const provider of providersOf.get(need) ?? []) {
        const state = color.get(provider) ?? WHITE
        if (state === GRAY) return true
        if (state === WHITE && visit(provider)) return true
      }
    }
    color.set(name, BLACK)
    return false
  }
  return tools.some((t) => (color.get(t.name) ?? WHITE) === WHITE && visit(t.name))
}

export function formatPipelineGaps(gaps: string[], availableTools: string[]): string {
  if (gaps.length === 0) return ""

  return [
    `Missing data signals: [${gaps.join(", ")}]`,
    "Consider running tools that provide these before the current phase.",
  ].join("\n")
}
