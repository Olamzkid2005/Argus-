# Supply Chain Reference

> Methodology for auditing software supply chain attack surfaces.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Package managers and registries (npm, PyPI, Maven, NuGet, crates.io, RubyGems)
- Dependency resolution logic
- Plugin/extension systems
- Build tool plugin ecosystems
- Container image supply chain
- Action/workflow reuse systems

---

## Primary Vulnerability Classes

### 1. Dependency Confusion

- Public package with same name as private/internal package
- Package manager resolves public (higher version) over private
- Scope/namespace squatting

**Detection:** Check if internal package names exist on public registries. Check resolution priority configuration.

### 2. Typosquatting

- Packages with names similar to popular packages
- Homoglyph attacks (visual similarity)
- Namespace/scope confusion

### 3. Compromised Dependencies

- Maintainer account takeover → malicious release
- Malicious code in pre/post-install scripts
- Conditional payload activation (environment-based, time-based)
- Obfuscated malicious code in otherwise legitimate packages

### 4. Install Script Execution

- npm: `preinstall`, `postinstall`, `prepare` scripts
- Python: `setup.py` execution during `pip install`
- Ruby: Native extension compilation (`extconf.rb`)
- Rust: `build.rs` execution during `cargo build`
- Go: CGO compilation during `go build`

**Audit:** Does the project execute untrusted code during dependency installation?

### 5. Lock File Manipulation

- Modified lock file introducing malicious dependency versions
- Lock file with different integrity hashes
- Lock file not committed (resolution differs between machines)
- Lock file pointing to non-registry sources

### 6. Container Image Supply Chain

- Base image from untrusted source
- Multi-stage build leaking secrets
- Image tag mutability (latest tag replaced)
- Missing image signature verification
- Layer caching with stale/vulnerable dependencies

### 7. Plugin/Extension Abuse

- Plugin loading without signature verification
- Plugin search path manipulation
- DLL sideloading / library path injection
- Plugin dependency resolution separate from host

---

## Dependency Analysis Workflow

```
1. Enumerate all dependencies (direct + transitive)
2. Check for known vulnerabilities (CVE databases)
3. Check for dependency confusion risk (internal names on public registries)
4. Analyze install scripts for dangerous behavior
5. Check lock file integrity and completeness
6. Review dependency update/resolution configuration
7. Assess plugin/extension loading mechanisms
```

---

## Key Questions

1. Are internal package names unique from public registry names?
2. Do any dependencies execute code during installation?
3. Is the lock file committed, reviewed, and integrity-verified?
4. Are dependencies pinned to exact versions with integrity hashes?
5. Are container base images from trusted, verified sources?
6. Is there a dependency update review process?
7. Are plugins loaded from verified, trusted sources only?
