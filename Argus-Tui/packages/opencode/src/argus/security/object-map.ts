/**
 * Engagement-owned object map shared by Python and TypeScript consumers (W2.2).
 *
 * The Python `security_verification.object_map` module persists this document as
 * `<engagement data dir>/engagements/<id>/object-map.json`. Both runtimes read
 * the same JSON schema: endpoint, method, object type, object ID, authoritative
 * owner, owner response evidence and the other-identity access result.
 */

import { readFileSync } from "fs"
import { join } from "path"
import { StoragePaths } from "../storage/paths"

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

/** Load the engagement-owned map from its persisted JSON file. */
export function loadObjectMap(engagementId: string): EngagementObjectMap | null {
  if (!engagementId.trim()) return null
  const path = join(StoragePaths.engagementDir(engagementId), "object-map.json")
  try {
    return parseObjectMap(JSON.parse(readFileSync(path, "utf-8")))
  } catch {
    return null
  }
}

/** Find the mapped runtime object matching an observed endpoint URL. */
export function mappedObjectForEndpoint(
  map: EngagementObjectMap,
  endpoint: string,
): MappedObject | null {
  const normalize = (value: string): string => {
    try {
      const url = new URL(value, map.target || "http://localhost")
      return `${url.origin}${url.pathname.replace(/\/+$/, "")}`
    } catch {
      return value.replace(/\/+$/, "")
    }
  }
  const wanted = normalize(endpoint)
  return (
    map.objects.find((item) => normalize(item.endpoint) === wanted) ??
    map.objects.find(
      (item) =>
        normalize(item.endpoint).startsWith(wanted) || wanted.startsWith(normalize(item.endpoint)),
    ) ??
    null
  )
}

/** Resolve a role key in the credential map for a mapped owner/accessor identity. */
export function roleForMappedIdentity(
  roles: Record<string, { username?: string }>,
  preferredRole: string,
  identity: string,
): string {
  if (preferredRole && roles[preferredRole]) return preferredRole
  const wanted = identity.trim().toLowerCase()
  for (const [role, creds] of Object.entries(roles)) {
    if (role.trim().toLowerCase() === wanted) return role
    if ((creds.username ?? "").trim().toLowerCase() === wanted) return role
  }
  return preferredRole
}

/** Build the discovered-resource description for the TS object-access verifier. */
export function resourceFromMappedObject(
  map: EngagementObjectMap,
  item: MappedObject,
  roles: Record<string, { username?: string }> = {},
): {
  url: string
  ownerRole: string
  accessorRole: string
  ownerMarker: string
  source: "recon"
  evidenceRef: string
} {
  const accessorRole = roleForMappedIdentity(
    roles,
    String(item.other_identity_access?.role ?? ""),
    String(item.other_identity_access?.role ?? ""),
  )
  return {
    url: item.endpoint,
    ownerRole: roleForMappedIdentity(roles, item.role, item.owner),
    accessorRole,
    ownerMarker: item.owner,
    source: "recon",
    evidenceRef: `object-map:${map.engagement_id}:${item.endpoint}`,
  }
}
