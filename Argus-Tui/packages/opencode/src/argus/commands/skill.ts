/**
 * `argus skill` — inspect and verify the imported skill library.
 *
 * Read-only by design. Nothing here can modify the library, run a skill or
 * affect an engagement: it reports metadata, documents and integrity so an
 * operator can review what Argus knows and where it came from.
 */

import type { SkillRecord } from "../skills/types"

export interface SkillCommandOptions {
  json?: boolean
  limit?: number
  raw?: boolean
}

type Action = "list" | "show" | "search" | "categories" | "verify" | "provenance"

export async function skillCommand(action: Action, args: string[], options: SkillCommandOptions = {}): Promise<string> {
  const { SkillRegistry, resolveLibraryRoot, SkillLibraryUnavailableError } = await import("../skills/registry")
  const root = resolveLibraryRoot()
  if (!root) {
    throw new SkillLibraryUnavailableError(
      "No skill library installed. Expected skills/library/argus-index.json in the Argus package.",
    )
  }
  const registry = SkillRegistry.load(root)

  switch (action) {
    case "list": {
      const category = args[0]
      const limit = options.limit && options.limit > 0 ? options.limit : 200
      const records = (category ? registry.list().filter((r) => r.category === category) : registry.list()).slice(0, limit)
      if (options.json) return JSON.stringify(records, null, 2) + "\n"
      return renderList(records, registry.libraryVersion, registry.skillCount)
    }
    case "categories": {
      const categories = registry.categories
      if (options.json) return JSON.stringify(categories, null, 2) + "\n"
      const lines = [`Skill categories (${Object.keys(categories).length}, ${registry.skillCount} skills):`, ""]
      for (const [name, count] of Object.entries(categories).sort(([a], [b]) => a.localeCompare(b))) {
        lines.push(`  ${name.padEnd(20)} ${String(count).padStart(4)}`)
      }
      return lines.join("\n") + "\n"
    }
    case "search": {
      const query = args.join(" ")
      if (!query.trim()) throw new Error("usage: argus skill search <query>")
      const records = registry.search(query, options.limit ?? 25)
      if (options.json) return JSON.stringify(records, null, 2) + "\n"
      return renderList(records, registry.libraryVersion, registry.skillCount)
    }
    case "show": {
      const id = args[0]
      if (!id) throw new Error("usage: argus skill show <skill-id>")
      const record = registry.get(id) ?? registry.find(id)[0]
      if (!record) throw new Error(`skill not found: ${id}`)
      const { SkillLoader } = await import("../skills/loader")
      const loader = new SkillLoader(registry, { maxBytesPerSkill: 1024 * 1024 })
      const loaded = loader.load(
        { id: record.id, libraryVersion: registry.libraryVersion, contentHash: record.contentHash, reason: "operator inspection" },
        { maxBytesPerSkill: 1024 * 1024 },
      )
      if (options.json) {
        return JSON.stringify({ ...record, body: loaded.body, truncated: loaded.truncated }, null, 2) + "\n"
      }
      return renderRecord(record, registry.libraryVersion, loaded.body)
    }
    case "provenance": {
      const id = args[0]
      if (!id) throw new Error("usage: argus skill provenance <skill-id>")
      const record = registry.get(id) ?? registry.find(id)[0]
      if (!record) throw new Error(`skill not found: ${id}`)
      const { attributionLines } = await import("../skills/provenance")
      const lines = [
        `Skill: ${record.name} (${record.id})`,
        ...attributionLines(record.source),
        `Quality: ${record.tier} ${record.score}/30`,
        `Content hash: ${record.contentHash}`,
        `Library: ${registry.libraryVersion}`,
        `Upstream collection: ${registry.upstream.repository} @ ${registry.upstream.commit}`,
        "",
        "Files:",
        ...record.files.map((file) => `  ${file.sha256.slice(0, 12)}  ${file.bytes.toString().padStart(8)}  ${file.path}`),
      ]
      return lines.join("\n") + "\n"
    }
    case "verify": {
      const { verifyLibrary } = await import("../skills/validator")
      const report = verifyLibrary({ root })
      if (options.json) return JSON.stringify(report, null, 2) + "\n"
      return renderVerify(report)
    }
    default:
      throw new Error(`unknown skill action: ${String(action)}`)
  }
}

/** Non-zero exit for a failed integrity check, so CI and scripts can gate on it. */
export function skillCommandExitCode(action: string, output: string, options: SkillCommandOptions): number {
  if (action !== "verify") return 0
  // The exit code must describe the verification result in both output modes:
  // `--json` changes the rendering, never whether a failed library looks fine
  // to a script reading `$?`.
  if (options.json) {
    try {
      const report = JSON.parse(output) as { ok?: unknown }
      return report.ok === true ? 0 : 1
    } catch {
      return 1
    }
  }
  return output.startsWith("Skill library integrity: OK") ? 0 : 1
}

function renderList(records: SkillRecord[], libraryVersion: string, total: number): string {
  const lines = [`Skills (${records.length} of ${total}) — library ${libraryVersion}`, "─".repeat(78)]
  for (const record of records) {
    const label = `${record.tier}/${record.score}`.padEnd(10)
    lines.push(`${label} ${record.category.padEnd(18)} ${record.id}`)
  }
  return lines.join("\n") + "\n"
}

function renderRecord(record: SkillRecord, libraryVersion: string, body: string): string {
  const lines = [
    `# ${record.name}`,
    "",
    `- id: ${record.id}`,
    `- category: ${record.category} (cluster ${record.cluster})`,
    `- quality: ${record.tier} ${record.score}/30`,
    `- phases: ${record.phases.join(", ") || "none"}`,
    `- advisory capabilities: ${record.relatedCapabilities.join(", ") || "none"}`,
    `- source: ${record.source.repository} (${record.source.licence})`,
    `- content hash: ${record.contentHash}`,
    `- library: ${libraryVersion}`,
    "",
    `description: ${record.description}`,
    "",
    "─".repeat(78),
    body,
  ]
  return lines.join("\n") + "\n"
}

function renderVerify(report: Awaited<ReturnType<typeof import("../skills/validator").verifyLibrary>>): string {
  const lines: string[] = []
  lines.push(report.ok ? "Skill library integrity: OK" : "Skill library integrity: FAILED")
  lines.push(`  library: ${report.libraryVersion}`)
  lines.push(`  skills: ${report.skillCount}`)
  lines.push(`  documents checked: ${report.fileCount}`)
  lines.push(`  excluded by licence review: ${report.excludedCount}`)
  if (report.issues.length > 0) {
    lines.push("", "Issues:")
    for (const issue of report.issues) lines.push(`  ${issue.fatal ? "FATAL" : "warn "} ${issue.id}: ${issue.problem}`)
  }
  if (report.missingFiles.length > 0) {
    lines.push("", "Missing files:")
    for (const file of report.missingFiles) lines.push(`  ${file}`)
  }
  if (report.hashMismatches.length > 0) {
    lines.push("", "Hash mismatches:")
    for (const mismatch of report.hashMismatches) {
      lines.push(`  ${mismatch.id}/${mismatch.path}: expected ${mismatch.expected.slice(0, 12)}, got ${mismatch.actual.slice(0, 12)}`)
    }
  }
  return lines.join("\n") + "\n"
}
