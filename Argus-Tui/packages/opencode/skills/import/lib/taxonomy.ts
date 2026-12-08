/**
 * Deterministic derivation of Argus-facing skill metadata.
 *
 * Everything here is computed from the upstream index and the skill document
 * itself. Nothing is authored per-skill, so adding a skill to the collection
 * requires no manual metadata work and the output is reproducible from the
 * pinned upstream snapshot.
 *
 * These derivations are ADVISORY. `relatedCapabilities` and `phases` describe
 * where a skill is useful so discovery can rank it; they never grant a tool,
 * a capability, or an authorization.
 */

import { normaliseText, tokenize } from "../../../src/argus/skills/text"

export interface DerivedMetadata {
  name: string
  triggers: string[]
  keywords: string[]
  technologies: string[]
  concepts: string[]
  phases: string[]
  relatedCapabilities: string[]
  /** Skills that must exist for this skill to be selected (advisory metadata). */
  requiresSkills: string[]
}

/**
 * Argus-owned per-skill metadata corrections.
 *
 * Category-level phase defaults are deliberately coarse: a `web-exploit`
 * document can be reconnaissance (source-leak discovery), analysis
 * (`vuln_scan`) or evidence validation (`verification`). Only skills listed
 * here get a narrower, explicit phase set; every other skill keeps its
 * category/derived phases.
 *
 * `requiresSkills` is enforced by discovery and the loader. A skill whose
 * prerequisite is absent is not silently selected: it is reported as skipped
 * with the missing dependency.
 */
export const SKILL_METADATA_OVERRIDES: Record<
  string,
  { phases?: string[]; technologies?: string[]; requiresSkills?: string[] }
> = {
  "web-exploit/source-leak--hunt-source-leak": {
    phases: ["recon", "vuln_scan", "verification"],
  },
  "web-exploit/ctf-competition-scenarios--competition-bundle-sourcemap-recovery": {
    requiresSkills: ["ctf-sandbox-orchestrator"],
  },
}

/** Technology vocabulary matched against the skill text. Values are the canonical names. */
const TECHNOLOGY_ALIASES: Record<string, string[]> = {
  graphql: ["graphql"],
  javascript: ["javascript", "ecmascript", "js bundle"],
  typescript: ["typescript", "ts source"],
  react: ["react", "reactjs"],
  angular: ["angular"],
  vue: ["vue.js", "vuejs", "vue 3"],
  nextjs: ["next.js", "nextjs"],
  nodejs: ["node.js", "nodejs"],
  express: ["express", "expressjs"],
  django: ["django"],
  flask: ["flask"],
  spring: ["spring boot", "spring framework"],
  rails: ["ruby on rails", "rails"],
  laravel: ["laravel"],
  php: ["php"],
  java: ["java"],
  dotnet: ["\\.net", "dotnet", "asp.net"],
  wordpress: ["wordpress", "wp-admin"],
  drupal: ["drupal"],
  joomla: ["joomla"],
  kubernetes: ["kubernetes", "k8s"],
  docker: ["docker"],
  terraform: ["terraform"],
  ansible: ["ansible"],
  aws: ["aws", "amazon web services"],
  azure: ["azure"],
  gcp: ["gcp", "google cloud"],
  s3: ["s3 bucket", "s3"],
  lambda: ["lambda"],
  active_directory: ["active directory", "\\bad\\b", "domain controller"],
  kerberos: ["kerberos"],
  ldap: ["ldap"],
  entra: ["entra id", "azure ad"],
  okta: ["okta"],
  jwt: ["jwt", "json web token"],
  oauth: ["oauth"],
  saml: ["saml"],
  openid: ["openid connect", "oidc"],
  android: ["android"],
  ios: ["ios", "iphone"],
  windows: ["windows"],
  linux: ["linux"],
  macos: ["macos", "osx"],
  mysql: ["mysql"],
  postgresql: ["postgres", "postgresql"],
  mssql: ["mssql", "sql server"],
  oracle: ["oracle database", "oracle db"],
  mongodb: ["mongodb", "mongo"],
  redis: ["redis"],
  elasticsearch: ["elasticsearch"],
  nginx: ["nginx"],
  apache: ["apache http"],
  iis: ["iis"],
  tomcat: ["tomcat"],
  grafana: ["grafana"],
  jenkins: ["jenkins"],
  gitlab: ["gitlab"],
  github: ["github"],
  jira: ["jira"],
  confluence: ["confluence"],
  vpn: ["vpn"],
  wifi: ["wi-fi", "wifi", "802.11"],
  bluetooth: ["bluetooth", "ble"],
  zigbee: ["zigbee"],
  zwave: ["z-wave", "zwave"],
  mqtt: ["mqtt"],
  modbus: ["modbus"],
  scada: ["scada"],
  solidity: ["solidity"],
  ethereum: ["ethereum", "evm"],
  solana: ["solana"],
  llm: ["llm", "large language model", "gpt", "claude"],
  telegram: ["telegram"],
}

/** Security concepts matched against the skill text. */
const CONCEPT_ALIASES: Record<string, string[]> = {
  sql_injection: ["sql injection", "\\bsqli\\b"],
  xss: ["cross-site scripting", "\\bxss\\b"],
  ssrf: ["server-side request forgery", "\\bssrf\\b"],
  idor: ["\\bidor\\b", "insecure direct object"],
  bola: ["\\bbola\\b", "broken object level"],
  bfla: ["\\bbfla\\b", "broken function level"],
  mass_assignment: ["mass assignment"],
  command_injection: ["command injection", "os command"],
  rce: ["remote code execution", "\\brce\\b"],
  path_traversal: ["path traversal", "directory traversal", "lfi"],
  file_upload: ["file upload"],
  xxe: ["\\bxxe\\b", "xml external entity"],
  ssti: ["server-side template injection", "\\bssti\\b"],
  deserialization: ["deserialization", "deserialisation"],
  csrf: ["\\bcsrf\\b", "cross-site request forgery"],
  open_redirect: ["open redirect"],
  subdomain_takeover: ["subdomain takeover", "dangling cname"],
  credential_access: ["credential access", "credential dumping", "lsass", "mimikatz"],
  privilege_escalation: ["privilege escalation", "privesc", "local privilege"],
  lateral_movement: ["lateral movement", "psexec", "wmiexec"],
  persistence: ["persistence", "backdoor", "scheduled task"],
  exfiltration: ["exfiltration", "data exfiltration"],
  c2: ["command and control", "c2 server", "cobalt strike", "sliver"],
  evasion: ["defense evasion", "amsi", "av evasion", "edr bypass"],
  cloud_metadata: ["instance metadata", "169.254.169.254", "cloud metadata"],
  container_escape: ["container escape", "privileged container"],
  prompt_injection: ["prompt injection", "indirect prompt"],
  llm_jailbreak: ["jailbreak", "guardrail bypass"],
  ai_info_disclosure: ["model extraction", "system prompt leak"],
  wireless_attack: ["wireless attack", "rogue ap", "deauth"],
  supply_chain: ["supply chain", "dependency confusion"],
  secret_exposure: ["secret exposure", "leaked secret", "api key leak"],
  deserialization_java: ["ysoserial", "java deserialization"],
  smb: ["\\bsmb\\b"],
  kerberoasting: ["kerberoasting", "kerberoast"],
  asrep: ["as-rep", "asreproast"],
  dcsync: ["dcsync"],
  ransomware: ["ransomware"],
  osint: ["\\bosint\\b", "open source intelligence"],
  api_security: ["api security", "rest api", "graphql api"],
  mobile_security: ["mobile security", "apk"],
  firmware: ["firmware"],
  reverse_engineering: ["reverse engineering", "disassembly", "ghidra"],
  exploit_development: ["exploit development", "buffer overflow", "heap overflow"],
  cryptography: ["cryptography", "cipher", "encryption"],
  web3: ["smart contract", "web3", "defi"],
  reporting: ["report writing", "reporting methodology", "executive summary"],
  verification: ["verify", "verification", "reproduce", "proof"],
}

/** Category → assessment phases where the skill can guide work. */
const CATEGORY_PHASES: Record<string, string[]> = {
  "recon-osint": ["recon"],
  "web-recon-js": ["recon"],
  "web-exploit": ["vuln_scan", "verification"],
  "cloud-attacks": ["vuln_scan", "post_exploitation"],
  "ad-attacks": ["vuln_scan", "post_exploitation"],
  "cred-access": ["post_exploitation"],
  "lateral-movement": ["post_exploitation"],
  privesc: ["post_exploitation"],
  persistence: ["post_exploitation"],
  exfiltration: ["post_exploitation"],
  c2: ["post_exploitation"],
  evasion: ["post_exploitation"],
  weaponization: ["vuln_scan"],
  "exploit-dev": ["vuln_scan"],
  "network-exploit": ["vuln_scan"],
  cryptography: ["vuln_scan"],
  "iot-hardware": ["vuln_scan"],
  mobile: ["vuln_scan"],
  wireless: ["recon", "vuln_scan"],
  web3: ["vuln_scan"],
  "ai-llm-redteam": ["ai_testing"],
  methodology: ["recon", "vuln_scan", "verification"],
  reporting: ["reporting"],
}

/** Concept → existing Argus capability, advisory only. */
const CONCEPT_CAPABILITIES: Record<string, string> = {
  sql_injection: "sqli_detection",
  xss: "xss_detection",
  ssrf: "ssrf_check",
  command_injection: "command_injection",
  rce: "command_injection",
  api_security: "api_probing",
  bola: "api_probing",
  bfla: "api_probing",
  mass_assignment: "api_probing",
  idor: "api_probing",
  credential_access: "credential_analysis",
  secret_exposure: "secret_detection",
  prompt_injection: "ai_vulnerability_testing",
  llm_jailbreak: "ai_vulnerability_testing",
  ai_info_disclosure: "ai_vulnerability_testing",
  privilege_escalation: "post_exploitation",
  lateral_movement: "lateral_movement",
  persistence: "post_exploitation",
  exfiltration: "database_exfiltration",
  cloud_metadata: "cloud_metadata_probe",
  osint: "web_recon",
  subdomain_takeover: "web_recon",
  verification: "finding_verification",
  reporting: "report_generation",
  exploit_development: "vulnerability_scanning",
  cryptography: "vulnerability_scanning",
  xxe: "vulnerability_scanning",
  ssti: "template_scanning",
  deserialization: "vulnerability_scanning",
  path_traversal: "content_discovery",
  file_upload: "vulnerability_scanning",
  open_redirect: "phishing_chain",
  csrf: "session_hijack_attempt",
  web3: "vulnerability_scanning",
  kerberoasting: "credential_analysis",
  asrep: "credential_analysis",
  dcsync: "credential_analysis",
  smb: "lateral_movement",
  wireless_attack: "web_recon",
}

/** Phase additions driven by concepts, independent of category. */
const CONCEPT_PHASES: Record<string, string[]> = {
  sql_injection: ["vuln_scan"],
  xss: ["vuln_scan"],
  ssrf: ["vuln_scan"],
  idor: ["api_discovery"],
  bola: ["api_discovery"],
  bfla: ["api_discovery"],
  mass_assignment: ["api_discovery"],
  api_security: ["api_discovery"],
  jwt: ["auth_detection"],
  oauth: ["auth_detection"],
  saml: ["auth_detection"],
  credential_access: ["auth_detection"],
  prompt_injection: ["ai_testing"],
  llm_jailbreak: ["ai_testing"],
  ai_info_disclosure: ["ai_testing"],
  verification: ["verification"],
  reporting: ["reporting"],
  osint: ["recon"],
}

/** Match a vocabulary term and its aliases against text. */
function matchVocabulary(text: string, vocabulary: Record<string, string[]>): string[] {
  const haystack = normaliseText(text)
  const found: string[] = []
  for (const [canonical, aliases] of Object.entries(vocabulary)) {
    if (aliases.some((alias) => phraseMatches(haystack, alias))) found.push(canonical)
  }
  return found
}

/**
 * Match an alias that may be a regex (contains `\`) or a plain phrase.
 *
 * Every plain alias is matched on token boundaries, not by substring. The
 * previous version used `includes()` for aliases longer than three characters,
 * so `java` matched `javascript` and a React/Next.js skill was indexed as a
 * Java skill. Boundaries are ASCII letter/digit based because the vocabulary
 * is normalised to lowercase ASCII before matching.
 */
function phraseMatches(haystack: string, alias: string): boolean {
  if (alias.includes("\\")) {
    try {
      return new RegExp(alias, "i").test(haystack)
    } catch {
      return haystack.includes(alias)
    }
  }
  const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  return new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, "i").test(haystack)
}

function uniq(values: string[]): string[] {
  return [...new Set(values.filter(Boolean))]
}

/**
 * Derive all Argus-facing metadata for one skill.
 *
 * The keyword list is deliberately bounded so the generated index stays
 * lightweight: it indexes what discovery actually matches on (name, cluster,
 * triggers, technologies, concepts, first part of the description).
 */
export function deriveMetadata(input: {
  collectionDir: string
  cluster: string
  category: string
  description: string
  entryText: string
  shortTokens: ReadonlySet<string>
  name: string
}): DerivedMetadata {
  const frontmatter = parseFrontmatter(input.entryText)
  const displayName = chooseName(frontmatter.name, input.name, input.cluster)
  const description = (input.description || frontmatter.description || "").trim()
  const searchText = normaliseText(
    [displayName, input.cluster, description, frontmatter.tags.join(" "), frontmatter.triggers.join(" ")].join(" "),
  )

  const triggers = uniq([
    ...frontmatter.triggers,
    ...extractTriggers(description),
    ...frontmatter.tags,
  ]).slice(0, 40)

  const override = SKILL_METADATA_OVERRIDES[input.collectionDir]
  const technologies = override?.technologies ?? matchVocabulary(searchText, TECHNOLOGY_ALIASES)
  const concepts = uniq([...matchVocabulary(searchText, CONCEPT_ALIASES), ...conceptFromCluster(input.cluster)])

  const phases =
    override?.phases ??
    uniq([
      ...(CATEGORY_PHASES[input.category] ?? []),
      ...concepts.flatMap((concept) => CONCEPT_PHASES[concept] ?? []),
    ])
  const requiresSkills = override?.requiresSkills ?? []

  const relatedCapabilities = uniq(concepts.map((concept) => CONCEPT_CAPABILITIES[concept] ?? ""))

  const keywords = uniq([
    ...tokenize(displayName, input.shortTokens),
    ...tokenize(input.cluster, input.shortTokens),
    ...tokenize(description.slice(0, 600), input.shortTokens),
    ...triggers.flatMap((trigger) => tokenize(trigger, input.shortTokens)),
    ...technologies,
    ...concepts,
  ]).slice(0, 120)

  return {
    name: displayName,
    triggers,
    keywords,
    technologies,
    concepts,
    phases,
    relatedCapabilities,
    requiresSkills,
  }
}

/**
 * Choose a human-meaningful skill name.
 *
 * Upstream metadata sometimes names a skill `SKILL` or `skill.md` (the file
 * name, not the skill). Prefer the document's own frontmatter name, then the
 * declared skill name, then the cluster slug — never a bare file name.
 */
function chooseName(frontmatterName: string, declaredName: string, cluster: string): string {
  const generic = /^(skill|skills|readme|index|skill\.md)$/i
  const clean = (value: string) => value.replace(/\.md$/i, "").trim()
  const candidates = [clean(frontmatterName), clean(declaredName), cluster]
  for (const candidate of candidates) {
    if (candidate && !generic.test(candidate)) return candidate
  }
  return cluster || declaredName
}

/** Cluster slugs are descriptive; split them into concept hints. */
function conceptFromCluster(cluster: string): string[] {
  const lower = cluster.toLowerCase()
  const hints: string[] = []
  const table: Array<[string, string]> = [
    ["sqli", "sql_injection"],
    ["nosql", "sql_injection"],
    ["xss", "xss"],
    ["ssrf", "ssrf"],
    ["idor", "idor"],
    ["bola", "bola"],
    ["jwt", "jwt"],
    ["oauth", "oauth"],
    ["saml", "saml"],
    ["kerberos", "kerberos"],
    ["ldap", "ldap"],
    ["privesc", "privilege_escalation"],
    ["persistence", "persistence"],
    ["exfil", "exfiltration"],
    ["evasion", "evasion"],
    ["c2", "c2"],
    ["osint", "osint"],
    ["web3", "web3"],
    ["prompt", "prompt_injection"],
    ["llm", "llm_jailbreak"],
    ["report", "reporting"],
  ]
  for (const [needle, concept] of table) {
    if (lower.includes(needle) && !hints.includes(concept)) hints.push(concept)
  }
  return hints
}

export interface Frontmatter {
  name: string
  description: string
  tags: string[]
  triggers: string[]
}

/**
 * Parse the YAML frontmatter of a skill document.
 *
 * Only the fields discovery uses are extracted. This is not a YAML parser:
 * skill documents are untrusted input and the importer must not execute or
 * fully interpret them. Unsupported structure is ignored, never thrown on.
 */
export function parseFrontmatter(text: string): Frontmatter {
  if (!text.startsWith("---")) return { name: "", description: "", tags: [], triggers: [] }
  const end = text.indexOf("\n---", 3)
  if (end === -1) return { name: "", description: "", tags: [], triggers: [] }
  const block = text.slice(3, end)
  const result: Frontmatter = { name: "", description: "", tags: [], triggers: [] }
  const lines = block.split(/\r?\n/)
  let currentList: "tags" | "triggers" | null = null
  let descriptionLines: string[] = []
  let inDescription = false

  for (const line of lines) {
    const listItem = line.match(/^\s*-\s+(.*)$/)
    if (listItem && currentList) {
      const value = stripQuotes(listItem[1].trim())
      if (currentList === "tags") result.tags.push(value)
      else result.triggers.push(value)
      continue
    }
    const pair = line.match(/^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$/)
    if (pair) {
      inDescription = false
      currentList = null
      const key = pair[1].toLowerCase()
      const value = stripQuotes(pair[2].trim())
      if (key === "name") result.name = value
      if (key === "description") {
        inDescription = true
        descriptionLines = value ? [value] : []
      }
      if (key === "tags") {
        if (value.startsWith("[")) {
          result.tags.push(...value.replace(/^\[|\]$/g, "").split(",").map((v) => stripQuotes(v.trim())))
        } else if (value === "") {
          currentList = "tags"
        } else {
          result.tags.push(value)
        }
      }
      if (key === "triggers") {
        if (value === "") currentList = "triggers"
        else result.triggers.push(...value.split(",").map((v) => stripQuotes(v.trim())))
      }
      continue
    }
    // Continuation line of a multi-line description (`description: >`).
    if (inDescription) {
      const trimmed = line.trim()
      if (trimmed === "" || trimmed === ">" || trimmed === "|") continue
      descriptionLines.push(trimmed)
    }
  }
  result.description = descriptionLines.join(" ")
  return result
}

function stripQuotes(value: string): string {
  if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
    return value.slice(1, -1)
  }
  return value
}

/** Pull `Triggers: a, b, c` clauses out of a description. */
export function extractTriggers(description: string): string[] {
  const match = description.match(/Triggers?:\s*(.+?)(?:\.\s|\.$|$)/i)
  if (!match) return []
  return match[1]
    .split(/,|;|\band\b/)
    .map((part) => part.trim().replace(/\.$/, ""))
    .filter((part) => part.length > 1 && part.length < 80)
}

/** Load the upstream short-token list (MIT-licensed RedCat glue). */
export function loadShortTokens(content: string): Set<string> {
  const tokens = new Set<string>()
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith("#")) continue
    tokens.add(trimmed.toLowerCase())
  }
  return tokens
}

/** Load upstream synonym groups as a token → group-terms map. */
export function loadSynonyms(content: string): Map<string, string[]> {
  const map = new Map<string, string[]>()
  for (const line of content.split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith("#")) continue
    const terms = line.split("\t").map((t) => t.trim().toLowerCase()).filter(Boolean)
    if (terms.length < 2) continue
    for (const term of terms) map.set(term, terms.filter((t) => t !== term))
  }
  return map
}
