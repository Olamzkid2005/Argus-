# Target Classification Reference

> Decision tree and heuristics for classifying a repository into the correct research category.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Classification Decision Tree

```
START
│
├── Is this a kernel, driver, or hypervisor?
│   └── YES → Systems / Kernel
│
├── Is this a browser, renderer, or sandboxed execution environment?
│   └── YES → Browser / Sandbox
│
├── Is this C/C++ software handling untrusted input (parsers, codecs, protocol handlers)?
│   └── YES → Native Memory-Safety
│       └── Also check: Parsers (references/parsers.md)
│
├── Is this a proxy, gateway, load balancer, or reverse proxy?
│   └── YES → Proxy / Gateway
│       └── Also check: Distributed Systems
│
├── Is this a distributed system (microservices, service mesh, orchestrator, broker)?
│   └── YES → Distributed Systems
│
├── Is this a container runtime (Docker, containerd, runc, Podman)?
│   └── YES → Container Runtime
│       └── Also check: Sandbox Boundaries
│
├── Is this cloud infrastructure (control plane, API server, IAM, resource manager)?
│   └── YES → Cloud Control Plane
│
├── Is this CI/CD tooling (Jenkins, GitHub Actions, build systems)?
│   └── YES → CI/CD / Supply Chain
│
├── Is this a CLI tool, local agent, or developer tooling?
│   └── YES → CLI / Agent / Dev Tooling
│
├── Is this PowerShell-based or Windows automation?
│   └── YES → PowerShell / Windows Automation
│
├── Is this a Java application (Spring, middleware, enterprise)?
│   └── YES → Java Platform
│       └── Also check: Serialization, Web App (if applicable)
│
├── Is this .NET / ASP.NET?
│   └── YES → .NET Platform
│       └── Also check: Serialization, Web App (if applicable)
│
├── Is this a web application or API backend?
│   └── YES → Enterprise Middleware / Backend (web-app.md)
│
└── Does it handle serialization/deserialization as a core function?
    └── YES → Serialization
```

---

## Multi-Classification Rules

Most real targets span multiple categories. Apply these rules:

1. **Primary classification** determines the lead methodology
2. **Secondary classifications** add supplementary heuristics
3. **Always load** `generic-sinks.md` and `exploit-patterns.md` regardless of classification
4. **Supply chain** applies whenever plugins, extensions, dependencies, or package resolution exists
5. **Serialization** applies whenever the target deserializes untrusted data in any format
6. **Sandbox boundaries** applies whenever the target enforces any form of isolation

---

## Classification Signals

### Language-Based Signals

| Language | Likely Categories |
|---|---|
| C | Kernel, Native Memory, Parsers, Container Runtime |
| C++ | Browser, Native Memory, Parsers, Distributed |
| Java | Java Platform, Distributed, Enterprise, CI/CD |
| C# | .NET Platform, Enterprise, Cloud |
| Go | Distributed, Container Runtime, CLI, Cloud, Proxy |
| Rust | Native (safe + unsafe boundaries), CLI, Distributed |
| Python | CLI, DevTooling, Web App, CI/CD |
| TypeScript/JavaScript | Web App, CLI, Electron (→ Browser/Sandbox) |
| PowerShell | PowerShell / Windows Automation |
| Ruby | Web App, CLI, DevTooling |

### Architecture Signals

| Signal | Indicates |
|---|---|
| Makefile + kbuild / Kconfig | Kernel |
| chromium/blink/mojo references | Browser |
| Dockerfile / OCI references | Container Runtime |
| Helm charts / K8s manifests | Cloud / Distributed |
| Jenkinsfile / .github/workflows | CI/CD |
| pom.xml / build.gradle | Java Platform |
| .csproj / .sln | .NET Platform |
| setup.py / pyproject.toml + CLI entry | CLI / DevTooling |
| Proxy/filter/route pipeline | Proxy / Gateway |
| Plugin/extension loading mechanism | Supply Chain risk surface |

### Interface Signals

| Interface Pattern | Indicates |
|---|---|
| ioctl / syscall handlers | Kernel |
| IPC / Mojo / message passing | Browser / Sandbox |
| HTTP routing / middleware pipeline | Web App / Proxy |
| gRPC / protobuf service definitions | Distributed |
| CLI argument parsing (argparse, cobra, clap) | CLI Tooling |
| Remote/Invoke-Command/PSSession | PowerShell |
| Container image / namespace / cgroup mgmt | Container Runtime |

---

## Classification Output Format

After classification, document:

```
Target:          [repository name]
Primary Class:   [main category]
Secondary Class: [additional categories, if any]
Loaded Refs:     [list of reference files to load]
Rationale:       [why this classification was chosen]
Key Signals:     [specific files/patterns that drove the classification]
```

---

## Anti-Patterns: Classification Failures

| Failure | Consequence |
|---|---|
| Treating a kernel module as a web app | Miss memory corruption, report irrelevant XSS patterns |
| Treating Chromium as an API backend | Miss sandbox escapes, focus on wrong trust model |
| Treating a proxy as a monolith app | Miss request smuggling, routing abuse |
| Treating a CLI tool as a server | Miss local privilege escalation, focus on network attacks |
| Treating PowerShell as generic scripting | Miss invocation abuse, COM exploitation, remoting trust |
| Ignoring multi-classification | Miss cross-boundary attack chains |

**Rule:** If classification feels uncertain, examine the top-level README, build configuration, and directory structure before committing. Wrong classification = wrong methodology = wrong results.
