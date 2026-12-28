import { afterEach, describe, expect, test } from "bun:test"

import {
  autoBriefCacheTtlMs,
  clearAutoBriefCache,
  readAutoBriefCache,
  writeAutoBriefCache,
} from "../../../src/argus/prompt/auto-brief-cache"

afterEach(() => {
  delete process.env.ARGUS_AUTO_BRIEF_CACHE_MS
  clearAutoBriefCache()
})

describe("automatic brief cache", () => {
  test("reads a fresh entry and honours the TTL override", () => {
    writeAutoBriefCache("eng-a|https://app.test|authority-coordinator", "brief-a")
    expect(readAutoBriefCache("eng-a|https://app.test|authority-coordinator")).toBe("brief-a")
    expect(readAutoBriefCache("eng-a|https://app.test|attacker")).toBeUndefined()
    process.env.ARGUS_AUTO_BRIEF_CACHE_MS = "0"
    expect(autoBriefCacheTtlMs()).toBe(0)
    expect(readAutoBriefCache("eng-a|https://app.test|authority-coordinator")).toBeUndefined()
  })

  test("clear drops every cached brief so learning is visible on the next turn", () => {
    writeAutoBriefCache("eng-a|https://app.test|authority-coordinator", "brief-a")
    writeAutoBriefCache("eng-a|https://app.test|attacker", "brief-b")
    clearAutoBriefCache()
    expect(readAutoBriefCache("eng-a|https://app.test|authority-coordinator")).toBeUndefined()
    expect(readAutoBriefCache("eng-a|https://app.test|attacker")).toBeUndefined()
  })
})
