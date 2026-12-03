/**
 * Deadline helper for CLI smoke tests that touch the real MCP worker.
 *
 * Those tests accept "the worker never answered" as a pass: they only assert
 * the CLI process does not crash. Racing the handler against a deadline is the
 * right shape, but the deadline MUST be shorter than the enclosing test
 * timeout. If Bun's test timeout fires first, Bun kills the test (and the
 * worker it spawned) mid-cleanup instead of letting the test resolve, which on
 * CI turns a slow worker into a terminated job rather than a reported result.
 *
 * This helper also attaches a rejection handler to the losing promise, so a
 * handler that fails after the deadline cannot surface as an unhandled
 * rejection in the test runner.
 */

export type SettleOutcome = "completed" | "caught" | "timeout"

export async function settleWithin(
  work: () => unknown,
  deadlineMs: number,
): Promise<SettleOutcome> {
  let timer: ReturnType<typeof setTimeout> | undefined

  const deadline = new Promise<SettleOutcome>((resolve) => {
    timer = setTimeout(() => resolve("timeout"), deadlineMs)
  })

  const run = Promise.resolve()
    .then(work)
    .then<SettleOutcome>(() => "completed")
    .catch<SettleOutcome>(() => "caught")

  try {
    return await Promise.race([run, deadline])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}
