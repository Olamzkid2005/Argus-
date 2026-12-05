# Cloud Control Plane Reference

> Methodology for auditing cloud infrastructure software, control planes, and resource management systems.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Cloud provider control planes (API servers, resource managers)
- IAM / identity systems
- Infrastructure-as-Code tools (Terraform providers, Pulumi)
- Cloud-native API servers
- Multi-tenant cloud platforms
- Cloud storage/compute/network management

---

## Primary Vulnerability Classes

### 1. Privilege Escalation

- IAM policy manipulation (self-grant permissions)
- Role assumption chain abuse
- Service account impersonation
- Permission boundary bypass
- Resource policy vs identity policy conflicts

### 2. Tenant Isolation Failures

- Cross-tenant resource access via API manipulation
- Metadata leakage between tenants
- Shared infrastructure abuse (noisy neighbor → data leak)
- Resource ID prediction/enumeration across tenants

### 3. API Abuse

- Missing authorization on management APIs
- SSRF via cloud metadata endpoint (169.254.169.254)
- Parameter injection in cloud API calls
- Inconsistent authorization between API versions
- Batch/bulk operation authorization bypass

### 4. Infrastructure-as-Code Risks

- Terraform provider vulnerabilities (state file secrets, provider bugs)
- State file manipulation (inject resources, modify attributes)
- Module supply chain (malicious Terraform modules)
- Plan vs Apply inconsistencies
- Backend storage misconfigurations

### 5. Secret Management

- Secrets in environment variables, config files, code
- Inadequate secret rotation
- Secret access logging gaps
- KMS key policy misconfigurations
- Secret sprawl across services

### 6. Network Boundary Bypass

- VPC/network peering misconfigurations
- Security group / firewall rule gaps
- Private endpoint exposure
- DNS-based attacks within cloud networks

---

## Audit Focus Areas

### Identity & Access Management
```
Check:
├── Can a user escalate their own permissions?
├── Are service accounts overly permissive?
├── Can role assumption be chained to reach admin?
├── Are resource policies consistent with identity policies?
├── Can cross-account access be abused?
└── Are temporary credentials properly scoped and rotated?
```

### API Authorization Model
```
For each API endpoint:
├── What authentication is required?
├── What authorization checks are performed?
├── Are there parameter-level authorization gaps?
├── Can API versioning bypass newer security controls?
└── Are batch operations authorized individually or as a group?
```

### Multi-Tenancy
```
For each shared resource:
├── How is tenant isolation enforced?
├── Can tenant identifiers be manipulated?
├── Is there cross-tenant data leakage through errors, timing, or side channels?
└── Are resource quotas enforced per-tenant?
```

---

## Key Questions

1. Can a low-privilege user escalate to admin via IAM manipulation?
2. Are service accounts following least-privilege?
3. Is tenant isolation enforced at every layer (API, data, network)?
4. Can cloud metadata endpoints be accessed from unexpected positions?
5. Are secrets properly managed and rotated?
6. Can IaC tools be used as an attack vector?
