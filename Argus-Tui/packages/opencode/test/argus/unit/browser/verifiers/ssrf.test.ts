/**
 * SSRF verifier behaviour (P6).
 *
 * A plain HTTP response is not proof: every endpoint answers something. The
 * verifier may only report `reproduced` when a probe response carries an
 * internal/cloud-metadata success marker, and only when a harmless control
 * request did not return the same markers. A run whose probes never completed
 * is `inconclusive`, never a clean negative.
 */
import { describe, expect, test } from "bun:test"
import { SSRFVerifier } from "../../../../../src/argus/browser/verifiers/ssrf"
import { ProofStatus } from "../../../../../src/argus/shared/types"

const TARGET = "https://example.com"

function makePage(body: string, status = 200) {
  return {
    goto: async () => ({ status: () => status } as any),
    url: () => TARGET,
    textContent: async () => body,
    evaluate: async () => status,
    waitForLoadState: async () => {},
    waitForTimeout: async () => {},
    close: async () => {},
  }
}

const PROBE_COUNT = 16

function makeEngine(opts: {
  probeBody?: string
  controlBody?: string
  failAll?: boolean
}) {
  let call = 0
  return {
    launch: async () => {},
    close: async () => {},
    createContext: async () => ({ newPage: async () => makePage(""), close: async () => {} }),
    navigate: async (_url: string) => {
      call++
      if (opts.failAll) throw new Error("connection refused")
      const body = call <= PROBE_COUNT
        ? (opts.probeBody ?? "<html><body>welcome</body></html>")
        : (opts.controlBody ?? "<html><body>welcome</body></html>")
      return makePage(body)
    },
    captureScreenshot: async () => Buffer.from("shot"),
  }
}

async function runVerifier(engine: unknown) {
  const verifier = new SSRFVerifier(engine as never, TARGET, "/fetch?url=")
  await verifier.setup()
  await verifier.execute()
  return verifier.verify()
}

describe("SSRFVerifier proof", () => {
  test("confirms cloud metadata only when a probe carries the marker", async () => {
    const result = await runVerifier(makeEngine({
      probeBody: '{"instance-id": "i-123", "ami-id": "ami-456"}',
    }))

    expect(result.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(result.passed).toBe(true)
    expect(result.summary).toContain("Cloud metadata")
    expect(result.controls?.map((c) => c.kind)).toContain("harmless-control-url")
  })

  test("does not confirm an ordinary 200 response with no internal marker", async () => {
    const result = await runVerifier(makeEngine({ probeBody: "<html>welcome</html>" }))

    expect(result.proofStatus).toBe(ProofStatus.NOT_REPRODUCED)
    expect(result.passed).toBe(false)
  })

  test("does not confirm when the harmless control leaks the same markers", async () => {
    const result = await runVerifier(makeEngine({
      probeBody: "<html>welcome</html>",
      controlBody: '{"instance-id": "i-123"}',
    }))

    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.passed).toBe(false)
    expect(result.summary).toContain("control")
  })

  test("is inconclusive when no probe completes", async () => {
    const result = await runVerifier(makeEngine({ failAll: true }))

    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.passed).toBe(false)
    expect(result.summary).toContain("inconclusive")
  })
})
