import { describe, expect, test } from "bun:test"
import {
  objectsAccessedByOtherIdentity,
  objectsOwnedBy,
  parseObjectMap,
} from "../../../../src/argus/security/object-map"

const sample = {
  schema_version: 1,
  engagement_id: "ENG-w2",
  target: "http://127.0.0.1:8000",
  generated_at: "2026-01-01T00:00:00Z",
  sources: ["openapi:/openapi.json"],
  request_count: 7,
  max_requests: 40,
  truncated: false,
  objects: [
    {
      endpoint: "http://127.0.0.1:8000/api/data/1",
      method: "GET",
      object_type: "data",
      object_id: "1",
      owner: "bob",
      role: "owner",
      owner_response: { status_code: 200 },
      other_identity_access: { role: "accessor", received_owner_data: true },
      response_fields: ["id", "owner", "balance"],
      sensitive_fields: ["balance"],
    },
  ],
}

describe("shared object map", () => {
  test("parses the Python-persisted schema", () => {
    const map = parseObjectMap(sample)
    expect(map.engagement_id).toBe("ENG-w2")
    expect(objectsOwnedBy(map, "BOB")).toHaveLength(1)
    expect(objectsAccessedByOtherIdentity(map)).toHaveLength(1)
  })

  test("rejects an unsupported schema version", () => {
    expect(() => parseObjectMap({ ...sample, schema_version: 2 })).toThrow()
  })

  test("rejects a map not tied to an engagement", () => {
    expect(() => parseObjectMap({ ...sample, engagement_id: "" })).toThrow()
  })
})
