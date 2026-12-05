# Container Runtime Reference

> Methodology for auditing container runtimes, image builders, and orchestration components.


> **CRITICAL MANDATE: ZERO AI SLOP**
> Do not report generic SAST findings, theoretical missing checks, or low-impact issues (e.g., ReDoS, DoS, resource exhaustion, missing headers, theoretical CSRF). Denial of Service findings are categorically out of scope. Only use this methodology to hunt for **1 solid, unconditionally exploitable, bug-bounty rewardable High/Critical vulnerability**.

---

## Target Profile

- Container runtimes (runc, containerd, CRI-O, Podman)
- Image builders (Docker BuildKit, Kaniko, Buildah)
- Container orchestration (Kubernetes components — kubelet, kube-apiserver)
- Container networking (CNI plugins, overlay networks)
- Container storage (CSI plugins, volume management)

---

## Primary Vulnerability Classes

### 1. Container Escape

**Most critical vulnerability class for container runtimes.**

**Vectors:**
- Exploiting runc/runtime vulnerabilities (CVE-2019-5736 pattern: overwrite host runc binary)
- Mounting host filesystem into container (`-v /:/host`)
- Privileged container with host capabilities
- Host PID/network/IPC namespace access
- `/proc` or `/sys` abuse from within container
- Kernel exploit from within container (shared kernel)
- Device access (`/dev/sda`, `/dev/mem`)

**Audit:**
```
Container Process → [syscall / interface] → Kernel → Host
Check: What namespace/cgroup/seccomp restrictions are in place?
Check: What host resources are mounted/accessible?
Check: What capabilities does the container have?
```

### 2. Image Vulnerabilities

- Dockerfile instructions leaking secrets (build args, COPY, ENV)
- Multi-stage build secret leakage (secrets in intermediate layers)
- Writable root filesystem with sensitive paths
- SUID binaries in container image
- Running as root by default

### 3. Orchestration Abuse

- Kubernetes RBAC escalation (create pod → mount secrets → escalate)
- Service account token abuse (automounted tokens)
- etcd access (unencrypted secrets)
- Kubelet API access (unauthenticated kubelet)
- Admission controller bypass
- Pod security policy/standards bypass

### 4. Network Escape

- Container-to-host network access
- Cross-namespace network access (missing NetworkPolicy)
- DNS spoofing within cluster
- Service mesh bypass
- Cloud metadata endpoint access from container

### 5. Volume/Mount Abuse

- Host path mounts exposing sensitive host files
- Shared volumes between privileged and unprivileged containers
- PersistentVolume with overly permissive access
- CSI plugin vulnerabilities (path traversal, command injection)

### 6. Runtime Boundary Bugs

- OCI spec implementation errors in runtime
- Namespace joining/creation bugs
- Cgroup escape
- Seccomp profile bypass
- AppArmor/SELinux policy bypass
- Capability handling errors

---

## Container Escape Audit Workflow

1. **Enumerate capabilities:** What Linux capabilities does the container have?
2. **Check namespaces:** Is the container in separate PID/NET/MNT/UTS/IPC/USER namespaces?
3. **Check mounts:** What host paths are mounted? Is Docker socket mounted?
4. **Check seccomp:** Is a seccomp profile applied? What syscalls are allowed?
5. **Check MAC:** Is AppArmor/SELinux enforcing?
6. **Check privileges:** Is the container running as root? Is it privileged?
7. **Check devices:** What device nodes are accessible?
8. **Check networking:** Can the container reach the host? Cloud metadata?

---

## Dangerous Container Configurations

| Configuration | Risk |
|---|---|
| `--privileged` | Full host access, trivial escape |
| `--pid=host` | See host processes, ptrace |
| `--net=host` | Access host network services |
| `-v /var/run/docker.sock:/var/run/docker.sock` | Create privileged containers |
| `-v /:/host` | Full host filesystem access |
| `--cap-add SYS_ADMIN` | Mount, namespace, many escape vectors |
| `--cap-add SYS_PTRACE` | Process injection, debugging |
| `--security-opt apparmor=unconfined` | No AppArmor restriction |
| `--security-opt seccomp=unconfined` | No syscall filtering |

---

## Key Questions

1. Can a container escape to the host?
2. Are containers running with minimal capabilities?
3. Is the Docker socket or equivalent exposed to containers?
4. Are host paths mounted unnecessarily?
5. Is the container runtime up-to-date (known CVEs)?
6. Are Kubernetes RBAC policies following least privilege?
7. Can containers access cloud metadata endpoints?
