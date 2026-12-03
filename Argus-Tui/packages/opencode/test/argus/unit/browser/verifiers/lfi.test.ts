/**
 * LFI verifier behaviour (P6).
 *
 * A path traversal marker is only proof when the same parameter with a benign
 * filename does not return file markers. A control that also leaks markers is
 * `inconclusive`; a control that never completes is `inconclusive`, never a
 * clean negative.
 */
import { describe, expect, test } from "bun:test"
import { LFIVerifier } from "../../../../../src/argus/browser/verifiers/lfi"
import { ProofStatus } from "../../../../../src/argus/shared/types"

const TARGET = "https://example.com"
const PASSWD = "<html>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</html>"
const WELCOME = "<html><body>welcome</body></html>"

function makePage(body: string, status = 200) {
  return {
    goto: async () => ({ status: () => status } as any),
    url: () => TARGET,
    textContent: async () => body,
    evaluate: async () => null,
    waitForLoadState: async () => {},
    waitForTimeout: async () => {},
    close: async () => {},
  }
}

// The mock above needs per-page state; build it explicitly in one place.
function engineWithBodies(bodyFor: (url: string) => string, controlFails = false) {
  return {
    launch: async () => {},
    close: async () => {},
    createContext: async () => ({
      newPage: async () => {
        const page: any = {
          __body: WELCOME,
          goto: async (url: string) => {
            if (controlFails && url.endsWith("index.html")) {
              throw new Error("control connection failed")
            }
            page.__body = bodyFor(url)
            return { status: () => 200 }
          },
          textContent: async () => page.__body,
          evaluate: async () => null,
          waitForLoadState: async () => {},
          waitForTimeout: async () => {},
          close: async () => {},
        }
        return page
      },
      close: async () => {},
    }),
    navigate: async () => makePage(WELCOME),
    captureScreenshot: async () => Buffer.from("shot"),
  }
}

async function runVerifier(engine: unknown) {
  const verifier = new LFIVerifier(engine as never, TARGET, "file")
  await verifier.setup()
  await verifier.execute()
  return verifier.verify()
}

describe("LFIVerifier proof", () => {
  test("confirms a traversal only when the benign control is clean", async () => {
    const result = await runVerifier(engineWithBodies((url) =>
      url.includes("passwd") ? PASSWD : WELCOME,
    ))

    expect(result.proofStatus).toBe(ProofStatus.REPRODUCED)
    expect(result.passed).toBe(true)
    expect(result.summary).toContain("LFI confirmed")
    expect(result.controls?.map((c) => c.kind)).toContain("harmless-control-value")
  })

  test("does not confirm when file markers appear in the benign control", async () => {
    const result = await runVerifier(engineWithBodies(() => PASSWD))

    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.passed).toBe(false)
    expect(result.summary).toContain("control")
  })

  test("does not confirm a safe endpoint", async () => {
    const result = await runVerifier(engineWithBodies(() => WELCOME))

    expect(result.proofStatus).toBe(ProofStatus.NOT_REPRODUCED)
    expect(result.passed).toBe(false)
  })

  test("is inconclusive when the control cannot complete", async () => {
    const result = await runVerifier(
      engineWithBodies((url) => (url.includes("passwd") ? PASSWD : WELCOME), true),
    )

    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.passed).toBe(false)
  })
})
