# Distributed Systems Reference

> Methodology for auditing microservices, service meshes, orchestrators, and distributed architectures.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Microservice architectures, service mesh (Istio, Linkerd)
- Message brokers (Kafka, RabbitMQ, NATS)
- Orchestrators (Kubernetes components, Nomad)
- Distributed databases, consensus systems
- Event-driven architectures, CQRS/ES systems

---

## Primary Vulnerability Classes

### 1. Trust Boundary Collapse

- Service A trusts Service B implicitly → compromised B controls A
- Internal APIs accessible without authentication
- Network position assumed as authentication ("if it can reach me, it's trusted")
- Sidecar/proxy trust assumptions

**Audit:** Map every service-to-service call. For each: what authentication exists? What happens if the calling service is compromised?

### 2. Authentication Propagation Failures

- Auth tokens not forwarded correctly between services
- Token scope not narrowed when delegating to downstream services
- Service accounts with excessive permissions
- Missing token validation at each hop (trusting upstream validation)

### 3. SSRF Pivoting

- External → Service A (SSRF) → Service B (internal, no auth) → sensitive data
- Cloud metadata access from any internal position
- Service discovery abuse (DNS-based, consul, etcd)

### 4. Service Impersonation

- Missing mutual TLS or service identity verification
- Spoofable service identity headers (X-Service-Name, X-Internal)
- Kubernetes service account token theft → impersonate other services
- DNS poisoning within cluster network

### 5. Confused Deputy

- Service performs privileged action on behalf of requester without verifying requester's authorization
- Webhook/callback abuse (service acts on external trigger with internal privileges)
- Queue/message poisoning (attacker injects message that triggers privileged operation)

### 6. Tenant Isolation Failures

- Cross-tenant data access via shared services
- Tenant context not propagated or enforced at all hops
- Shared caches/queues leaking data between tenants
- Tenant ID inference or manipulation

### 7. Routing / Configuration Abuse

- Dynamic routing rules manipulable by attacker
- Service mesh configuration injection
- Traffic shifting/mirroring to attacker-controlled endpoints
- Config store (etcd, consul) access without proper ACLs

---

## Distributed Architecture Audit Points

### Inter-Service Communication
```
Service A ──[protocol]──▶ Service B
Check: Authentication? Authorization? Input validation?
Check: What if A is compromised? What can it make B do?
Check: Is the protocol susceptible to injection/smuggling?
```

### Event/Message Systems
- Can attacker inject messages into queues/topics?
- Is message origin verified?
- Can message content trigger dangerous operations (deserialization, command execution)?
- Message replay attacks?

### Configuration Stores
- Who can read/write configuration?
- Can configuration changes trigger code execution?
- Are secrets properly isolated from general config?
- Audit trail for config changes?

### Service Discovery
- Can attacker register malicious service endpoints?
- DNS spoofing within cluster
- Load balancer manipulation

---

## Kubernetes-Specific Audit Points

- RBAC misconfigurations (overly permissive ClusterRoles)
- Pod security: privileged containers, host namespace access
- Service account token automounting
- Network policies: default allow, missing egress rules
- Secrets management (secrets in environment, unencrypted etcd)
- Admission controller bypass
- Kubelet API access
- Container escape → node compromise → cluster compromise

---

## Key Questions

1. What is the trust model between services? Is it enforced or assumed?
2. Can an attacker with access to one service pivot to others?
3. Are internal APIs protected as rigorously as external APIs?
4. Is tenant isolation enforced at every layer (API, data, cache, queue)?
5. Can configuration changes lead to code execution or data exposure?
6. What is the blast radius of a single compromised service?
