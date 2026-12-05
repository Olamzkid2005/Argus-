# CI/CD & Build Systems Reference

> Methodology for auditing CI/CD pipelines, build systems, and deployment infrastructure.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- CI/CD platforms (Jenkins, GitHub Actions, GitLab CI, CircleCI, Azure DevOps)
- Build systems (Bazel, Gradle, Maven, Make)
- Artifact registries (Docker registries, npm registries, Maven repos)
- Deployment automation (ArgoCD, Flux, Spinnaker)
- Pipeline-as-code definitions

---

## Primary Vulnerability Classes

### 1. Pipeline Injection

- Workflow injection via branch/tag names, PR titles, commit messages
- Script injection in pipeline definitions using untrusted variables
- Template injection in CI configuration generators

**GitHub Actions specific:**
```yaml
# VULNERABLE — injects PR title into shell
- run: echo "${{ github.event.pull_request.title }}"

# SAFE — use environment variable
- run: echo "$TITLE"
  env:
    TITLE: ${{ github.event.pull_request.title }}
```

### 2. Secret Exfiltration

- Secrets accessible to untrusted code (PRs from forks)
- Secrets leaked in build logs, error messages, artifacts
- Secrets in environment variables accessible to all build steps
- Secret masking bypass (encoding, splitting, indirect reference)
- Exfiltration via DNS, HTTP callbacks, artifact uploads

### 3. Artifact Poisoning

- Build artifacts modified after creation but before deployment
- Unsigned artifacts accepted by deployment pipeline
- Artifact registry with insufficient access control
- Cache poisoning (build cache shared between trusted and untrusted builds)
- Dependency caching with cache key collision

### 4. Runner / Agent Compromise

- Self-hosted runners shared between public and private repos
- Runner persistence between builds (workspace not cleaned)
- Runner with excessive permissions (Docker socket, host network)
- Runner credential theft (cloud credentials, registry credentials)
- Container escape from build environment

### 5. Supply Chain Attacks

See `supply-chain.md` for detailed methodology.

### 6. Workflow Trust Abuse

- `pull_request_target` running untrusted code with write permissions
- Workflow dispatch with injectable inputs
- Reusable workflow reference manipulation (tag vs SHA)
- Actions from untrusted sources (typosquatting, compromised actions)
- Auto-merge / auto-approve exploitation

---

## Pipeline Architecture Audit

```
Code Push → Trigger → Build → Test → Package → Deploy
    │          │        │       │        │         │
    └──────────┴────────┴───────┴────────┴─────────┘
    At each stage: Who controls input? What secrets are available?
                   What permissions does the stage have?
                   Can artifacts be tampered with between stages?
```

### Key Boundaries
- **PR from fork:** Untrusted code. Should NOT have access to secrets.
- **PR from branch:** Semi-trusted. May have limited secret access.
- **Push to main:** Trusted. Full secret access typically granted.

Verify these boundaries are actually enforced.

---

## Jenkins-Specific

- Groovy sandbox escape (Script Security plugin bypass)
- Shared libraries with untrusted code
- Pipeline replay with modified code
- Agent-to-controller access (Remoting)
- Credential binding exposure
- Build parameter injection

## GitHub Actions-Specific

- `${{ }}` expression injection in `run` steps
- `pull_request_target` with checkout of PR code
- `GITHUB_TOKEN` permission scope
- Artifact upload/download without integrity verification
- Composite action injection
- Workflow `concurrency` abuse

## GitLab CI-Specific

- CI variable exposure to merge request pipelines
- Runner registration token leakage
- Trigger token abuse
- Include file manipulation
- Cache poisoning across projects

---

## Key Questions

1. Can untrusted code (PRs, forks) access secrets?
2. Are pipeline variables safely expanded (no injection)?
3. Are build artifacts signed and verified before deployment?
4. Are runners/agents properly isolated between builds?
5. Can the deployment pipeline be triggered with modified code?
6. Are dependencies and actions pinned to immutable references?
