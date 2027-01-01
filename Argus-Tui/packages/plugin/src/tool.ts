import { z } from "zod"

export type ToolContext = {
  sessionID: string
  messageID: string
  agent: string
  /**
   * Current project directory for this session.
   * Prefer this over process.cwd() when resolving relative paths.
   */
  directory: string
  /**
   * Project worktree root for this session.
   * Useful for generating stable relative paths (e.g. path.relative(worktree, absPath)).
   */
  worktree: string
  abort: AbortSignal
  metadata(input: { title?: string; metadata?: { [key: string]: any } }): void
  ask(input: AskInput): Promise<void>
}

type AskInput = {
  permission: string
  patterns: string[]
  always: string[]
  metadata: { [key: string]: any }
}

export type ToolAttachment = {
  type: "file"
  mime: string
  url: string
  filename?: string
}

export type ToolResult =
  | string
  | {
      title?: string
      output: string
      metadata?: { [key: string]: any }
      attachments?: ToolAttachment[]
    }

export type ToolDefinition = {
  description: string
  args: z.ZodRawShape
  execute(args: any, context: ToolContext): Promise<ToolResult>
  /**
   * Maps the validated tool arguments to the concrete permission input
   * patterns the host must check before running `execute`.
   *
   * The host checks `permission=<tool id>` against the effective ruleset for
   * every returned pattern, so a plugin that ignores `ctx.ask` is still stopped.
   * If the ruleset has pattern-scoped rules for the tool id and this mapping is
   * absent, the host fails closed.
   */
  permissionPatterns?: (args: any) => string[]
}

export function tool<Args extends z.ZodRawShape>(input: {
  description: string
  args: Args
  execute(args: z.infer<z.ZodObject<Args>>, context: ToolContext): Promise<ToolResult>
  permissionPatterns?: (args: z.infer<z.ZodObject<Args>>) => string[]
}): ToolDefinition {
  return input
}
tool.schema = z
