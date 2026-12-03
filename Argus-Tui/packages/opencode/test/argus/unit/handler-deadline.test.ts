import { describe, expect, test } from "bun:test"
import { settleWithin } from "../helpers/deadline"

describe("settleWithin", () => {
  test("reports completed for a handler that resolves", async () => {
    expect(await settleWithin(() => Promise.resolve(1), 1000)).toBe("completed")
  })

  test("reports caught for a handler that rejects", async () => {
    expect(
      await settleWithin(() => Promise.reject(new Error("worker failed")), 1000),
    ).toBe("caught")
  })

  test("reports timeout at its own deadline, not the test timeout", async () => {
    const started = performance.now()
    const outcome = await settleWithin(() => new Promise(() => {}), 25)
    const elapsed = performance.now() - started

    expect(outcome).toBe("timeout")
    // The point of the helper: the test regains control at the deadline.
    expect(elapsed).toBeLessThan(1000)
  }, 5000)

  test("a handler that rejects after the deadline is not an unhandled rejection", async () => {
    const outcome = await settleWithin(
      () =>
        new Promise((_resolve, reject) => {
          setTimeout(() => reject(new Error("late failure")), 20)
        }),
      5,
    )

    expect(outcome).toBe("timeout")
    // Give the late rejection time to fire. If settleWithin had not attached a
    // rejection handler, Bun would attribute it to this test and fail the run.
    await Bun.sleep(50)
    expect(true).toBe(true)
  })
})
