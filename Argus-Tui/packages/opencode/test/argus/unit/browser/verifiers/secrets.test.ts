/**
 * Secrets verifier behaviour (P6).
 *
 * Only a high-signal secret in the target response can be a proof claim. A
 * medium-confidence pattern is not enough, and a secret that the target root
 * also returns is not a unique exposure: without a completed, clean control the
 * verdict is `inconclusive`, never a clean reproduction.
 */
import { describe, expect, test } from "bun:test"
import { SecretsExposureVerifier } from "../../../../../src/argus/browser/verifiers/secrets"
import { ProofStatus } from "../../../../../src/argus/shared/types"

const TARGET = "https://example.com"
const SCAN = "https://example.com/app.js"
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
const LOW_SIGNAL = '<html>password = "hunter2"</html>'
const CLEAN = "<html><body>welcome</body></html>"

function makePage(body: string) {
  return {
    goto: async () => ({ status: () => 200 } as any),
    url: () => SCAN,
    textContent: async () => body,
    evaluate: async () => "",
    waitForLoadState: async () => {},
    waitForTimeout: async () => {},
    close: async () => {},
  }
}

function makeEngine(scanBody: string, controlBody: string) {
  let call = 0
  return {
    launch: async () => {},
    close: async () => {},
    createContext: async () => ({ newPage: async () => makePage(scanBody), close: async () => {} }),
    navigate: async (_url: string) => {
      call++
      return makePage(call === 1 ? scanBody : controlBody)
    },
    captureScreenshot: async () => Buffer.from("shot"),
  }
}

async function runVerifier(engine: unknown) {
  const verifier = new SecretsExposureVerifier(engine as never, TARGET, "/app.js")
  await verifier.setup()
  await verifier.execute()
  return verifier.verify()
}

describe("SecretsExposureVerifier proof", () => {
  test("confirms a high-confidence secret the control does not return", async () => {
    const result = await runVerifier(makeEngine(`<html>${AWS_KEY}</html>`, CLEAN))

    expect(result.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(result.passed).toBe(true)
    expect(result.summary).toContain("AWS Access Key")
    expect(result.controls?.map((c) => c.kind)).toContain("redaction-check")
  })

  test("does not confirm a medium-confidence pattern", async () => {
    const result = await runVerifier(makeEngine(LOW_SIGNAL, CLEAN))

    expect(result.proofStatus).toBe(ProofStatus.NOT_REPRODUCED)
    expect(result.passed).toBe(false)
  })

  test("does not confirm a clean page", async () => {
    const result = await runVerifier(makeEngine(CLEAN, CLEAN))

    expect(result.proofStatus).toBe(ProofStatus.NOT_REPRODUCED)
    expect(result.passed).toBe(false)
  })

  test("is inconclusive when the control returns the same secret", async () => {
    const result = await runVerifier(
      makeEngine(`<html>${AWS_KEY}</html>`, `<html>${AWS_KEY}</html>`),
    )

    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.passed).toBe(false)
    expect(result.summary).toContain("same value")
  })
})
