/**
 * Universal egress gate for the TUI shell and webfetch tools.
 *
 * The native MCP/registry tool path checks the engagement scope before every
 * scan. The shell tool did not: a model that could not use an authorized tool
 * could run `curl`, `python3 -c ...` or a generated `api.sh` script instead and
 * reach any destination. This module is the one decision point for shell and
 * webfetch network destinations.
 *
 * The module is deliberately dependency-free and takes the destination
 * verdict and file reader as callbacks, so the decision logic can be tested
 * without the TUI runtime. The runtime adapter (`shell-egress-runtime.ts`)
 * supplies the engagement scope decision.
 *
 * Policy:
 *  - A local command with no network-capable tool is allowed.
 *  - A network-capable command must name every destination literally.
 *  - A destination that cannot be determined (dynamic URL, script body with a
 *    network client and no literal destination) is refused, not guessed.
 *  - Every named destination must pass the supplied scope check.
 *  - Nested commands (`bash -c`, `$(...)`, backticks) and readable script
 *    files are analysed too.
 */

export type ScopeVerdict = { ok: true } | { ok: false; reason: string }

export type DestinationChecker = (destination: string) => ScopeVerdict

export type FileReader = (path: string) => string | undefined

export interface ShellEgressOptions {
  checkDestination: DestinationChecker
  readFile?: FileReader
  cwd?: string
  /** Maximum recursion depth for nested commands/scripts. */
  maxDepth?: number
}

export interface ShellAnalysis {
  isNetwork: boolean
  destinations: string[]
  unresolved: boolean
  tools: string[]
}

export interface ShellEgressDecision {
  allowed: boolean
  reason: string
  destinations: string[]
  tools: string[]
}

/** Commands that make outbound network connections on their own. */
const NETWORK_TOOLS: ReadonlySet<string> = new Set([
  "curl",
  "wget",
  "http",
  "https",
  "xh",
  "nc",
  "ncat",
  "netcat",
  "telnet",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "socat",
  "ftp",
  "dig",
  "nslookup",
  "host",
  "whois",
  "ping",
  "traceroute",
  "nmap",
  "masscan",
  "nuclei",
  "ffuf",
  "gobuster",
  "wfuzz",
  "feroxbuster",
  "dirb",
  "sqlmap",
  "nikto",
  "katana",
  "gau",
  "httpx",
  "subfinder",
  "amass",
  "dnsx",
  "naabu",
  "git",
  "openssl",
])

/** Interpreters that can open a socket when their input says so. */
const INTERPRETERS: ReadonlySet<string> = new Set([
  "python",
  "python2",
  "python3",
  "node",
  "bun",
  "deno",
  "perl",
  "ruby",
  "php",
])

/** Shells whose `-c` argument is itself a command. */
const SHELLS: ReadonlySet<string> = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"])

/** Flags whose value is never a destination. */
const NON_DESTINATION_FLAGS: ReadonlySet<string> = new Set([
  "-H",
  "--header",
  "-X",
  "--request",
  "-d",
  "--data",
  "--data-binary",
  "--data-raw",
  "--data-urlencode",
  "--form-string",
  "-F",
  "--form",
  "-o",
  "--output",
  "-O",
  "--remote-name",
  "-u",
  "--user",
  "-A",
  "--user-agent",
  "-e",
  "--referer",
  "-b",
  "--cookie",
  "-c",
  "--cookie-jar",
  "-T",
  "--upload-file",
  "-w",
  "--write-out",
  "-m",
  "--max-time",
  "--connect-timeout",
  "--retry",
  "--retry-delay",
  "-K",
  "--config",
  "--resolve",
  "--connect-to",
  "--cacert",
  "--cert",
  "--key",
  "--output-dir",
  "-P",
  "--directory-prefix",
  "--method",
  "--body",
  "--json",
  "-i",
  "--include",
  "-s",
  "--silent",
  "-S",
  "--show-error",
  "-L",
  "--location",
  "-k",
  "--insecure",
  "-v",
  "--verbose",
  "-f",
  "--fail",
  "-I",
  "--head",
  "-4",
  "-6",
])

const PREFIX_COMMANDS: ReadonlySet<string> = new Set([
  "sudo",
  "env",
  "command",
  "builtin",
  "exec",
  "time",
  "nohup",
  "then",
  "do",
  "else",
  "elif",
  "if",
  "while",
  "until",
  "nice",
  "ionice",
  "timeout",
  "watch",
  "xargs",
  "setsid",
  "stdbuf",
  "taskset",
  "chroot",
  "strace",
  "ltrace",
  "busybox",
  "flock",
])

/** Wrapper options that consume the next token as their value. */
const PREFIX_ARG_FLAGS: Record<string, ReadonlySet<string>> = {
  sudo: new Set([
    "-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-T", "-D", "-R",
    "--user", "--group", "--host", "--prompt", "--chdir",
  ]),
  env: new Set(["-u", "-C", "-S", "--unset", "--chdir", "--split-string"]),
  exec: new Set(["-a"]),
  nice: new Set(["-n", "--adjustment"]),
  ionice: new Set(["-c", "-n", "-p", "-t", "--class", "--classdata", "--pid"]),
  stdbuf: new Set(["-i", "-o", "-e", "--input", "--output", "--error"]),
  timeout: new Set(["-s", "-k", "--signal", "--kill-after"]),
  watch: new Set(["-n", "--interval"]),
  xargs: new Set([
    "-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-J", "-R",
    "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars",
    "--replace", "--eof",
  ]),
  strace: new Set(["-e", "-o", "-p", "-s", "-u", "--trace", "--output"]),
  ltrace: new Set(["-e", "-o", "-p", "-s", "-u"]),
  chroot: new Set(["--userspec", "--groups"]),
  flock: new Set(["-w", "-E"]),
}

/** Wrappers that take one leading positional argument before the command. */
const PREFIX_POSITIONALS: ReadonlySet<string> = new Set([
  "timeout",
  "taskset",
  "chroot",
  "flock",
])

const NETWORK_INDICATOR = new RegExp(
  [
    // Outbound CLI clients referenced inside scripts/heredocs.
    String.raw`\b(?:curl|wget)\b`,
    // Network libraries/calls, module-qualified so a bare `import requests`
    // in an otherwise local helper does not count as network activity.
    String.raw`\b(?:requests|httpx|aiohttp|urllib|urllib3|http\.client|ftplib|telnetlib|smtplib|imapclient|paramiko|websockets?|axios)\s*\.`,
    String.raw`\b(?:urlopen|open_connection|create_connection|fetch|got|net\.connect|http\.get|https\.get)\s*\(`,
    // Socket-level APIs. A bare `.connect(` is deliberately NOT an indicator:
    // local databases (`sqlite3.connect`, `psycopg2.connect` to a local
    // server) and other local objects use the same method name, so matching
    // it blocked ordinary local scripts and migration tooling.
    String.raw`\bsocket\.|\bsocket\s*\(|\bfrom\s+socket\s+import\b|\bssl\.wrap_socket\b`,
    // Literal remote schemes, including database DSNs.
    String.raw`\b(?:https?|wss?|ftp|sftp|ssh|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps):\/\/`,
  ].join("|"),
  "i",
)

/** File extensions that are local artifacts, never a bare network host. */
const LOCAL_FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  "py", "pyc", "pyo", "json", "jsonl", "ndjson", "txt", "md", "rst", "db",
  "sqlite", "sqlite3", "sql", "csv", "tsv", "log", "yaml", "yml", "toml",
  "ini", "cfg", "conf", "sh", "bash", "zsh", "js", "mjs", "cjs", "ts",
  "tsx", "jsx", "html", "htm", "css", "xml", "svg", "png", "jpg", "jpeg",
  "gif", "webp", "pdf", "zip", "gz", "tgz", "tar", "lock", "env", "pid",
  "sock", "tmp", "bak", "out", "err", "ipynb", "pem", "crt", "cert", "key",
  "map", "doc", "docx", "xls", "xlsx", "pt", "onnx", "whl", "egg",
])

/** `manifest.json`, `runner.py`, `out.txt`: a quoted filename, not a host. */
function looksLikeLocalFile(value: string): boolean {
  const text = stripQuotes(value).replace(/[,]+$/, "")
  const hostname = text.split("/")[0].split(":")[0].toLowerCase()
  const dot = hostname.lastIndexOf(".")
  if (dot === -1) return false
  return LOCAL_FILE_EXTENSIONS.has(hostname.slice(dot + 1))
}

const URL_PATTERN = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s'"`<>|;]+/gi

const HOST_LIKE =
  /^(?:localhost|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]|[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+)(?::\d{1,5})?(?:\/.*)?$/

function stripQuotes(token: string): string {
  if (token.length < 2) return token
  const first = token[0]
  const last = token[token.length - 1]
  if ((first === '"' || first === "'") && first === last) return token.slice(1, -1)
  return token
}

function baseName(token: string): string {
  const text = stripQuotes(token)
  const parts = text.split(/[\\/]/)
  return (parts[parts.length - 1] || text).toLowerCase()
}

/** Split a command into simple segments, descending into substitutions. */
export function splitSegments(command: string, depth = 0): string[] {
  if (depth > 4) return [command]
  let text = command
  const nested: string[] = []
  text = text.replace(/\$\(([^()]*)\)/g, (_match, inner: string) => {
    if (inner.trim()) nested.push(inner)
    return " "
  })
  text = text.replace(/`([^`]*)`/g, (_match, inner: string) => {
    if (inner.trim()) nested.push(inner)
    return " "
  })
  const segments: string[] = []
  let current = ""
  let quote = ""
  const push = () => {
    const trimmed = current.trim()
    if (trimmed) segments.push(trimmed)
    current = ""
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      current += ch
      if (ch === "\\" && quote === '"' && i + 1 < text.length) {
        current += text[++i]
        continue
      }
      if (ch === quote) quote = ""
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      current += ch
      continue
    }
    if (ch === "\\" && i + 1 < text.length) {
      current += ch + text[++i]
      continue
    }
    if (ch === "\n" || ch === "\r" || ch === ";") {
      push()
      continue
    }
    if ((ch === "&" || ch === "|") && text[i + 1] === ch) {
      push()
      i++
      continue
    }
    // A single `&` backgrounds the left side and starts a new command; it
    // separates segments just like `;`.
    if (ch === "|" || ch === "&") {
      push()
      continue
    }
    current += ch
  }
  push()
  return [...segments, ...nested.flatMap((inner) => splitSegments(inner, depth + 1))]
}

/** Tokenise one simple command, preserving quoted strings. */
export function tokenize(segment: string): string[] {
  const tokens: string[] = []
  let current = ""
  let quote = ""
  let has = false
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]
    if (quote) {
      if (ch === quote) quote = ""
      else current += ch
      has = true
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      has = true
      continue
    }
    if (/\s/.test(ch)) {
      if (has) {
        tokens.push(current)
        current = ""
        has = false
      }
      continue
    }
    current += ch
    has = true
  }
  if (has) tokens.push(current)
  return tokens
}

/** git subcommands that open a network connection. */
const GIT_NETWORK_SUBCOMMANDS: ReadonlySet<string> = new Set([
  "clone",
  "fetch",
  "pull",
  "push",
  "ls-remote",
  "submodule",
  "send-email",
])

/** git global options whose value is the next token, not the subcommand. */
const GIT_GLOBAL_ARG_FLAGS: ReadonlySet<string> = new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--config-env",
  "--exec-path",
  "--super-prefix",
  "--list-cmds",
])

/** The git subcommand, skipping global options and their values. */
function gitSubcommand(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (!arg) continue
    if (arg.startsWith("-")) {
      const flag = arg.split("=")[0]
      if (!arg.includes("=") && GIT_GLOBAL_ARG_FLAGS.has(flag)) i++
      continue
    }
    return arg
  }
  return undefined
}

function looksLikeHost(value: string): boolean {
  const text = stripQuotes(value).replace(/[,]+$/, "")
  if (!text || text.startsWith("-") || text.startsWith("/") || text.startsWith(".")) return false
  if (!text.includes("://") && looksLikeLocalFile(text)) return false
  if (text.includes("=") && !text.includes("://")) return false
  if (text.includes("@")) {
    const host = text.slice(text.lastIndexOf("@") + 1)
    return HOST_LIKE.test(host) || /^[a-zA-Z0-9.-]+$/.test(host.split(":")[0].split("/")[0])
  }
  return HOST_LIKE.test(text)
}

function hostFromDestination(destination: string): string {
  const value = destination.split("://").slice(1).join("://") || destination
  const authority = value.split(/[/?#]/)[0]
  const hostport = authority.includes("@") ? authority.slice(authority.lastIndexOf("@") + 1) : authority
  if (hostport.startsWith("[")) {
    const end = hostport.indexOf("]")
    return end === -1 ? hostport : hostport.slice(0, end + 1)
  }
  return hostport.split(":")[0]
}

/** Destinations whose host is computed at run time cannot be verified. */
function destinationIsDynamic(destination: string): boolean {
  return /[$`{}]/.test(destination) || destination.includes("\\")
}

function collectUrlLikes(text: string, out: string[]): void {
  const matches = text.match(URL_PATTERN) || []
  for (const match of matches) {
    const clean = match.replace(/[),.;]+$/, "")
    if (clean && !out.includes(clean)) out.push(clean)
  }
}

function collectQuotedHosts(text: string, out: string[]): void {
  const pattern = /["']((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d{1,5})?(?:\/[^"']*)?)["']/g
  let match: RegExpExecArray | null
  while ((match = pattern.exec(text)) !== null) {
    const host = match[1]
    if (!host || looksLikeLocalFile(host)) continue
    if (!out.some((item) => hostFromDestination(item) === hostFromDestination(host))) {
      out.push(host)
    }
  }
}

function analyzeText(text: string, out: ShellAnalysis, depth: number, opts: ShellEgressOptions): void {
  if (!NETWORK_INDICATOR.test(text)) return
  out.isNetwork = true
  const before = out.destinations.length
  // A dynamic URL such as f"https://{host}/x" or "https://host$P" cannot be
  // checked as written.
  const dynamic = /\b[a-z][a-z0-9+.-]*:\/\/[^\s'"`]*[$`{]/.test(text)
  collectUrlLikes(text, out.destinations)
  if (dynamic && out.destinations.length === 0) out.unresolved = true
  if (dynamic) {
    for (const dest of out.destinations) {
      if (destinationIsDynamic(dest)) out.unresolved = true
    }
  }
  collectQuotedHosts(text, out.destinations)
  if (out.destinations.length === before && !out.unresolved) {
    // Network client present but no literal destination: refuse rather than
    // guess what the process will connect to.
    out.unresolved = true
  }
}

function resolveScriptPath(token: string, cwd: string): string {
  if (token.startsWith("/")) return token
  if (token.startsWith("./") || token.startsWith("../")) {
    return `${cwd.replace(/\/+$/, "")}/${token.replace(/^\.\//, "")}`
  }
  if (token.includes("/")) return `${cwd.replace(/\/+$/, "")}/${token}`
  return token
}

function looksLikeScript(token: string): boolean {
  return /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|pl|rb|php)$/i.test(token) || token.startsWith("./") || token.startsWith("../")
}

function analyzeInterpreter(
  cmd: string,
  tokens: string[],
  rawSegment: string,
  out: ShellAnalysis,
  depth: number,
  opts: ShellEgressOptions,
): void {
  const cwd = opts.cwd ?? process.cwd()
  const args = tokens.slice(1)
  const codeFlagIndex = args.findIndex((arg) => arg === "-c" || arg === "-e" || arg === "--eval")
  if (codeFlagIndex !== -1) {
    const code = args[codeFlagIndex + 1] ?? ""
    if (NETWORK_INDICATOR.test(code) || NETWORK_INDICATOR.test(rawSegment)) {
      out.isNetwork = true
      out.tools.push(cmd)
      analyzeText(code || rawSegment, out, depth + 1, opts)
    }
    return
  }
  // `python script.py` / `node script.js`: inspect the script when readable.
  const scriptArg = args.find((arg) => !arg.startsWith("-"))
  if (scriptArg && looksLikeScript(scriptArg)) {
    const path = resolveScriptPath(scriptArg, cwd)
    const content = opts.readFile?.(path)
    if (content === undefined) {
      // The body is unknown; an interpreter can open sockets from anywhere.
      // Refuse instead of trusting the command line to mention the network.
      out.isNetwork = true
      out.tools.push(cmd)
      out.unresolved = true
      return
    }
    if (NETWORK_INDICATOR.test(content)) {
      out.isNetwork = true
      out.tools.push(cmd)
      analyzeText(content, out, depth + 1, opts)
    }
    return
  }
  // `python -m http.server` or `python -c` already handled; a bare interpreter
  // reading stdin can still run a network client.
  if (NETWORK_INDICATOR.test(rawSegment)) {
    out.isNetwork = true
    out.tools.push(cmd)
    analyzeText(rawSegment, out, depth + 1, opts)
  }
}

function analyzeSegment(segment: string, out: ShellAnalysis, depth: number, opts: ShellEgressOptions): void {
  if (depth > (opts.maxDepth ?? 4) || !segment.trim()) return

  // Bash pseudo-device /dev/tcp/host/port and /dev/udp/host/port.
  const devNet = segment.match(/\/dev\/(?:tcp|udp)\/([^\s'"/]+)\/(\d+)/)
  if (devNet) {
    out.isNetwork = true
    out.tools.push("/dev/tcp")
    addDestination(out, `${devNet[1]}:${devNet[2]}`)
  }

  const tokens = tokenize(segment)
  let index = 0
  while (index < tokens.length) {
    // Strip shell grouping and negation characters: `(curl ...)`,
    // `{ curl ...; }`, `! curl ...`.
    const token = tokens[index].replace(/^[({!]+/, "")
    if (!token) {
      index++
      continue
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      index++
      continue
    }
    const name = baseName(token)
    if (name === "command" && (tokens[index + 1] === "-v" || tokens[index + 1] === "-V")) {
      // `command -v name` only prints a path; it runs nothing.
      return
    }
    if (name === "eval") {
      const nested = tokens.slice(index + 1).join(" ")
      if (nested.trim()) {
        for (const inner of splitSegments(nested, depth + 1)) {
          analyzeSegment(inner, out, depth + 1, opts)
        }
      }
      return
    }
    if (name === "flock") {
      const cIndex = tokens.indexOf("-c", index + 1)
      if (cIndex !== -1) {
        const nested = tokens[cIndex + 1] ?? ""
        for (const inner of splitSegments(nested, depth + 1)) {
          analyzeSegment(inner, out, depth + 1, opts)
        }
        return
      }
    }
    if (!PREFIX_COMMANDS.has(name)) break
    index++
    const argFlags = PREFIX_ARG_FLAGS[name]
    while (index < tokens.length && tokens[index].startsWith("-") && tokens[index] !== "-") {
      const flag = tokens[index].split("=")[0]
      const inline = tokens[index].includes("=")
      index++
      if (argFlags?.has(flag) && !inline && index < tokens.length) index++
    }
    if (
      PREFIX_POSITIONALS.has(name) &&
      index < tokens.length &&
      !tokens[index].startsWith("-")
    ) {
      index++
    }
  }
  if (index >= tokens.length) return
  const commandToken = tokens[index].replace(/^[({!]+/, "")
  if (!commandToken) return
  const cmd = baseName(commandToken)
  const args = tokens.slice(index + 1)

  if (SHELLS.has(cmd)) {
    // Short options may be bundled: -c, -lc, -ec, -xc, ...
    const cIndex = args.findIndex((arg) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg))
    if (cIndex !== -1) {
      const nested = args[cIndex + 1] ?? ""
      for (const inner of splitSegments(nested, depth + 1)) {
        analyzeSegment(inner, out, depth + 1, opts)
      }
      return
    }
    const scriptArg = args.find((arg) => !arg.startsWith("-"))
    if (scriptArg && looksLikeScript(scriptArg)) {
      analyzeScriptFile(scriptArg, out, depth + 1, opts)
      return
    }
    return
  }

  if (INTERPRETERS.has(cmd)) {
    analyzeInterpreter(cmd, tokens.slice(index), segment, out, depth, opts)
    return
  }

  if (!NETWORK_TOOLS.has(cmd)) {
    // A script invoked directly (`./api.sh ...`): inspect it when readable.
    if ((commandToken.startsWith("./") || commandToken.startsWith("/") || looksLikeScript(commandToken)) && looksLikeScript(commandToken)) {
      const handled = analyzeScriptFile(commandToken, out, depth + 1, opts)
      if (handled) return
    }
    return
  }

  // git and openssl are in NETWORK_TOOLS because some of their subcommands reach
  // the network. Local subcommands (`git status`, `git log`, `git add`,
  // `git commit`, `git diff`, `openssl rand`, ...) are local computation and
  // must return before the analysis is marked as network: otherwise the gate
  // sees a network command with no destination and refuses every local git call.
  if (cmd === "git") {
    const sub = gitSubcommand(args)
    if (!sub || !GIT_NETWORK_SUBCOMMANDS.has(sub)) return
  }
  if (cmd === "openssl") {
    const sub = args.find((arg) => !arg.startsWith("-"))
    if (sub !== "s_client" && sub !== "s_time") return
  }

  out.isNetwork = true
  out.tools.push(cmd)

  const destinations: string[] = []
  collectUrlLikes(segment, destinations)

  let skipNext = false
  for (const arg of args) {
    if (skipNext) {
      skipNext = false
      continue
    }
    const text = stripQuotes(arg)
    if (text.startsWith("-")) {
      const flag = text.split("=")[0]
      if (text.includes("=")) {
        const value = text.slice(text.indexOf("=") + 1)
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) destinations.push(value)
        continue
      }
      if (NON_DESTINATION_FLAGS.has(flag) && !["-s", "-S", "-L", "-k", "-v", "-f", "-I", "-4", "-6", "-i"].includes(flag)) {
        skipNext = true
      }
      if (flag === "--url" || flag === "-u") {
        // curl -u is a credential flag; --url is a destination flag.
        if (flag === "--url") skipNext = false
      }
      continue
    }
    if (looksLikeHost(text)) {
      const dest = text.replace(/[,]+$/, "")
      if (!destinations.includes(dest)) destinations.push(dest)
    }
  }

  for (const dest of destinations) {
    if (destinationIsDynamic(dest)) out.unresolved = true
    addDestination(out, dest)
  }
  // A network client with no literal destination (variable, config file,
  // @file, or a script that builds the URL) cannot be checked.
  if (destinations.length === 0 && !out.unresolved) out.unresolved = true
}

function addDestination(out: ShellAnalysis, destination: string): void {
  const clean = destination.trim()
  if (!clean) return
  if (!out.destinations.includes(clean)) out.destinations.push(clean)
}

function analyzeScriptFile(
  scriptArg: string,
  out: ShellAnalysis,
  depth: number,
  opts: ShellEgressOptions,
): boolean {
  const path = resolveScriptPath(scriptArg, opts.cwd ?? process.cwd())
  const content = opts.readFile?.(path)
  if (content === undefined) {
    out.isNetwork = true
    out.unresolved = true
    return true
  }
  if (!NETWORK_INDICATOR.test(content)) return false
  // The script may be a plain python file or a shell script. Analyse the
  // content as shell commands; literal URLs are found either way.
  out.isNetwork = true
  const before = out.destinations.length
  for (const inner of splitSegments(content, depth + 1)) {
    analyzeSegment(inner, out, depth + 1, opts)
  }
  if (out.destinations.length === before && !out.unresolved) {
    analyzeText(content, out, depth + 1, opts)
  }
  return true
}

/** Analyse one shell command for network activity and destinations. */
export function analyzeShellCommand(command: string, opts: Omit<ShellEgressOptions, "checkDestination"> = {}): ShellAnalysis {
  const out: ShellAnalysis = { isNetwork: false, destinations: [], unresolved: false, tools: [] }
  if (typeof command !== "string" || command.trim() === "") return out
  // A heredoc feeds its body to the command, but newline splitting separates
  // the body from the command line. Scan the whole text when a heredoc is
  // present so body-level network use is checked, not skipped.
  if (/(?<!<)<<(?!=)/.test(command) && NETWORK_INDICATOR.test(command)) {
    analyzeText(command, out, 0, { ...opts, checkDestination: () => ({ ok: true }) })
  }
  // Piped source code fed to an interpreter's stdin (`echo "...code..." |
  // python3 -`) is not a command segment of its own. Scan the whole command.
  if (
    /\|\s*(?:python[0-9.]*|node|bun|deno|perl|ruby|php)(?:\s|$)/i.test(command) &&
    NETWORK_INDICATOR.test(command)
  ) {
    analyzeText(command, out, 0, { ...opts, checkDestination: () => ({ ok: true }) })
  }
  for (const segment of splitSegments(command)) {
    analyzeSegment(segment, out, 0, { ...opts, checkDestination: () => ({ ok: true }) })
  }
  return out
}

/**
 * Decide whether a shell command may run.
 *
 * Non-network commands are allowed. Every network command must have a known
 * destination and every destination must pass `checkDestination`.
 */
export function checkShellEgress(command: string, opts: ShellEgressOptions): ShellEgressDecision {
  const analysis = analyzeShellCommand(command, opts)
  if (!analysis.isNetwork) {
    return { allowed: true, reason: "", destinations: [], tools: [] }
  }
  if (analysis.unresolved) {
    return {
      allowed: false,
      reason:
        "network access refused: the command runs a network client but its destination cannot be verified. " +
        "Use an authorized Argus tool or a literal in-scope URL.",
      destinations: analysis.destinations,
      tools: analysis.tools,
    }
  }
  if (analysis.destinations.length === 0) {
    return {
      allowed: false,
      reason: "network access refused: the command has no verifiable destination",
      destinations: [],
      tools: analysis.tools,
    }
  }
  for (const destination of analysis.destinations) {
    const verdict = opts.checkDestination(destination)
    if (!verdict.ok) {
      return {
        allowed: false,
        reason: verdict.reason,
        destinations: analysis.destinations,
        tools: analysis.tools,
      }
    }
  }
  return {
    allowed: true,
    reason: `destination authorized: ${analysis.destinations.join(", ")}`,
    destinations: analysis.destinations,
    tools: analysis.tools,
  }
}

/** Decide whether the webfetch tool may fetch a URL. */
export function checkFetchEgress(url: string, opts: { checkDestination: DestinationChecker }): { ok: true } | { ok: false; reason: string } {
  if (typeof url !== "string" || url.trim() === "") {
    return { ok: false, reason: "network access refused: no URL was supplied" }
  }
  const destination = url.trim()
  if (destinationIsDynamic(destination)) {
    return { ok: false, reason: "network access refused: the URL is not a literal destination" }
  }
  return opts.checkDestination(destination)
}
