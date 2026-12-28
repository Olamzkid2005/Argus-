import { afterEach, describe, expect, test } from "bun:test"
import { canReuseEngagement, targetHost } from "../../../../src/argus/engagement/run-context"

describe("engagement target binding", () => {
  test("canonical host is stable across URL forms", () => {
    expect(targetHost("https://lab1.ctfbox.net/api/v1")).toBe("lab1.ctfbox.net")
    expect(targetHost("http://user:pass@LAB1.ctfbox.net:8080/x")).toBe("lab1.ctfbox.net")
    expect(targetHost("lab1.ctfbox.net:443")).toBe("lab1.ctfbox.net")
    expect(targetHost("https://[::1]:8443/")).toBe("::1")
  })

  test("a different lab hostname is a different target", () => {
    expect(targetHost("https://gablewrick.ctfbox.net")).not.toBe(targetHost("https://tarnblisset.ctfbox.net"))
    expect(targetHost("https://lab1.ctfbox.net")).not.toBe(targetHost("https://lab2.ctfbox.net"))
  })

  test("an engagement is reused only for the same host", () => {
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "https://gablewrick.ctfbox.net/api/v1")).toBe(true)
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "https://tarnblisset.ctfbox.net")).toBe(false)
  })

  test("bare host:port targets are network targets, not local paths", () => {
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "localhost:8080")).toBe(false)
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "intranet:8080")).toBe(false)
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "evidence/notes.txt")).toBe(true)
    expect(canReuseEngagement("https://gablewrick.ctfbox.net", "notes.txt")).toBe(false)
  })
})
