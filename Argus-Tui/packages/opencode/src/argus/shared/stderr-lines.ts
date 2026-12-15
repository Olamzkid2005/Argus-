import { StringDecoder } from "node:string_decoder"

/**
 * Line handling for a child process's stderr stream.
 *
 * A stream delivers chunks, not lines. Logging each chunk produced truncated
 * entries whenever a newline fell inside a chunk boundary ("Traceback (most
 * recent call las"), which made the worker trace the least readable part of the
 * log. The caller keeps the unterminated tail until its newline arrives.
 */

export interface StderrSplit {
  /** Complete, non-empty lines, in order. */
  lines: string[]
  /** Text after the last newline; hand it back with the next chunk. */
  carry: string
}

export function splitStderrLines(carry: string, chunk: string): StderrSplit {
  const parts = (carry + chunk).split(/\r?\n/)
  const next = parts.pop() ?? ""
  return {
    lines: parts.filter((line) => line.trim().length > 0),
    carry: next,
  }
}

/**
 * Stateful line splitter for a binary stream. A multi-byte UTF-8 character can
 * span two chunks, so bytes go through `StringDecoder` before any string
 * splitting. Call `flush()` on the stream's `end`/`close`, not on the child's
 * `exit`: stdio can stay open after the child has exited.
 */
export class StderrLineSplitter {
  private decoder = new StringDecoder("utf8")
  private carry = ""
  private flushed = false

  push(chunk: Buffer | string): string[] {
    if (this.flushed) return []
    const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk)
    const split = splitStderrLines(this.carry, text)
    this.carry = split.carry
    return split.lines
  }

  /** Emit any complete lines and the final unterminated line, once. */
  flush(): string[] {
    if (this.flushed) return []
    this.flushed = true
    const split = splitStderrLines(this.carry, this.decoder.end())
    this.carry = ""
    const lines = split.lines
    if (split.carry.trim().length > 0) lines.push(split.carry)
    return lines
  }
}

/**
 * Map a Python worker's stderr line to a log level. The worker writes
 * tracebacks and errors to the same stream as ordinary progress output, so
 * recording everything at INFO hid real failures among the noise.
 */
export function stderrLevel(line: string): "info" | "warn" | "error" {
  if (/(traceback|exception|error|fatal|critical|failed|failure)/i.test(line)) return "error"
  if (/\bwarn(ing)?\b/i.test(line)) return "warn"
  return "info"
}
