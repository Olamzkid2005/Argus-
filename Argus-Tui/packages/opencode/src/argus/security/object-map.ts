/**
 * Engagement-owned object map shared by Python and TypeScript consumers (W2.2).
 *
 * The Python `security_verification.object_map` module persists this document as
 * `<engagement data dir>/engagements/<id>/object-map.json`. Both runtimes read
 * the same JSON schema: endpoint, method, object type, object ID, authoritative
 * owner, owner response evidence and the other-identity access result.
 */

export interface MappedObject {
  endpoint: string
  method: string
  object_type: string
  object_id: string
  owner: string
  role: string
  owner_response: Record<string, unknown>
  other_identity_access: Record<string, unknown>
  response_fields: string[]
  sensitive_fields: string[]
}

export interface EngagementObjectMap {
  schema_version: 1
  engagement_id: string
  target: string
  generated_at: string
  sources: string[]
  request_count: number
  max_requests: number
  truncated: boolean
  objects: MappedObject[]
}

export class ObjectMapError extends Error {}

export function parseObjectMap(raw: unknown): EngagementObjectMap {
  if (!raw || typeof raw !== "object") {
    throw new ObjectMapError("object map must be a JSON object")
  }
  const data = raw as Record<string, unknown>
  if (data.schema_version !== 1) {
    throw new ObjectMapError(`unsupported object map schema version: ${String(data.schema_version)}`)
  }
  if (typeof data.engagement_id !== "string" || !data.engagement_id.trim()) {
    throw new ObjectMapError("object map must be tied to an engagement id")
  }
  const objects = Array.isArray(data.objects) ? data.objects : []
  return {
    schema_version: 1,
    engagement_id: data.engagement_id,
    target: String(data.target ?? ""),
    generated_at: String(data.generated_at ?? ""),
    sources: Array.isArray(data.sources) ? data.sources.map(String) : [],
    request_count: Number(data.request_count ?? 0),
    max_requests: Number(data.max_requests ?? 0),
    truncated: Boolean(data.truncated),
    objects: objects.map((entry) => {
      const item = (entry ?? {}) as Record<string, unknown>
      return {
        endpoint: String(item.endpoint ?? ""),
        method: String(item.method ?? "GET").toUpperCase(),
        object_type: String(item.object_type ?? "object"),
        object_id: String(item.object_id ?? ""),
        owner: String(item.owner ?? ""),
        role: String(item.role ?? ""),
        owner_response: (item.owner_response as Record<string, unknown>) ?? {},
        other_identity_access:
          (item.other_identity_access as Record<string, unknown>) ?? {},
        response_fields: Array.isArray(item.response_fields)
          ? item.response_fields.map(String)
          : [],
        sensitive_fields: Array.isArray(item.sensitive_fields)
          ? item.sensitive_fields.map(String)
          : [],
      }
    }),
  }
}

export function objectsOwnedBy(
  map: EngagementObjectMap,
  identity: string,
): MappedObject[] {
  const wanted = identity.trim().toLowerCase()
  return map.objects.filter((item) => item.owner.trim().toLowerCase() === wanted)
}

export function objectsAccessedByOtherIdentity(
  map: EngagementObjectMap,
): MappedObject[] {
  return map.objects.filter(
    (item) => item.other_identity_access?.received_owner_data === true,
  )
}
