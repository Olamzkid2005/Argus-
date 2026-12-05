# CLI / Agent / Dev Tooling Reference

> Methodology for auditing command-line tools, local agents, build tooling, and developer utilities.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- CLI tools (package managers, build tools, linters, formatters)
- Local agents (AI coding assistants, automation agents)
- Build systems (Make, Bazel, Gradle, Cargo, npm scripts)
- Package managers (npm, pip, cargo, gem, nuget)
- IDE extensions, editor plugins
- Git hooks, pre-commit frameworks

---

## Primary Vulnerability Classes

### 1. Command Injection

- User/config-supplied values interpolated into shell commands
- Unsafe `system()`, `exec()`, `child_process.exec()` with string concatenation
- Environment variable injection affecting executed commands
- Argument injection via special characters (`--`, `;`, `|`, `` ` ``, `$()`)

**Audit pattern:**
```
User input / config value → string interpolation → shell execution
Check: Is the input sanitized? Is parameterized execution used (execvp vs system)?
```

### 2. Path Traversal

- User-controlled paths without canonicalization
- Archive extraction (zip slip) without path validation
- Symlink following during file operations
- Relative path resolution from attacker-controlled working directory
- Temp file creation with predictable names (symlink race)

### 3. Config Poisoning

- Config files in untrusted locations (current directory, home directory)
- Config file formats that support code execution (YAML with `!!python/object`, `.rc` files with shell)
- Config precedence abuse (local config overrides global security settings)
- Environment variable precedence over config files

### 4. Plugin / Extension Abuse

- Plugin loading from untrusted paths
- Plugin code execution without sandboxing
- Plugin dependency confusion
- Hook scripts executed from untrusted sources
- Git hooks in cloned repositories

### 5. Supply Chain Execution

- Pre/post-install scripts in package dependencies
- Build script execution (npm scripts, setup.py, build.rs)
- Dependency confusion (public vs private package name collision)
- Typosquatting in dependency names
- Lock file manipulation

### 6. Unsafe Deserialization

- YAML.load() without safe loader in config parsing
- Pickle/Marshal in data file loading
- Custom format parsers with code execution capabilities

---

## Attack Scenarios

### Malicious Repository Clone
```
Attacker creates repo with:
├── .gitconfig / .gitattributes (config poisoning)
├── .git/hooks/* (hook execution)
├── package.json with install scripts
├── Makefile with embedded commands
└── Crafted config files (.eslintrc, .prettierrc, etc.)
```
User clones and runs any tool → arbitrary code execution.

### Dependency Confusion
```
Internal package: @company/utils (private registry)
Attacker publishes: @company/utils (public registry, higher version)
Package manager resolves public (higher version) → attacker code executes
```

### Argument Injection
```
CLI tool: tool --output $USER_SUPPLIED_FILENAME
Attacker supplies: "--config=/evil/path" or "; rm -rf /"
If tool uses shell execution: command injection
If tool passes to another tool: argument injection
```

---

## Audit Checklist

1. **How are external commands executed?** `system()` vs `execvp()` vs parameterized
2. **How are file paths constructed?** Concatenation vs proper path joining + canonicalization
3. **Where does configuration come from?** Current directory? User home? System? Precedence?
4. **How are plugins loaded?** What paths are searched? Is code execution sandboxed?
5. **What runs during dependency installation?** Install scripts, build hooks?
6. **How is user input used?** Directly in commands? In file paths? In config?
7. **Are there git hooks or similar auto-execution mechanisms?**
8. **What environment variables influence behavior?** Can they be poisoned?

---

## Key Questions

1. Can opening/cloning a malicious project execute arbitrary code?
2. Can a crafted config file in the project directory lead to code execution?
3. Are dependencies resolved in a way that's susceptible to confusion attacks?
4. Can arguments or file paths be injected through user-controlled values?
5. What is the privilege level of the tool? (root/admin vs user)
6. Are temporary files created securely?
