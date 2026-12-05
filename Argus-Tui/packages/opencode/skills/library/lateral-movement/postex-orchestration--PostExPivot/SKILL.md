---
name: PostExPivot
description: Post-exploitation state tracking and pivot management — profiles compromised hosts, tracks credentials, maps internal networks, maintains pivot chains, suggests next steps. USE WHEN post exploitation, got a shell, compromised host, privesc, credential found, pivot, lateral movement, loot, what now after shell, track access, network map, tunnel.
---

# PostExPivot

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

After gaining access to a host, tracks what you have, suggests post-exploitation steps, maps the internal network, and maintains the pivot chain.

## Customization

**Before executing, check for user customizations at:**
`~/.claude/PAI/USER/SKILLCUSTOMIZATIONS/PostExPivot/`

## Voice Notification

```bash
curl -s -X POST http://localhost:8888/notify \
  -H "Content-Type: application/json" \
  -d '{"message": "Running the WORKFLOWNAME workflow in the PostExPivot skill to ACTION"}' \
  > /dev/null 2>&1 &
```

## Workflow Routing

| Workflow | Trigger | File |
|----------|---------|------|
| **RegisterAccess** | "got shell on", "compromised", "access to", "logged in" | `Workflows/RegisterAccess.md` |
| **PostExEnum** | "post exploitation", "privesc", "enumerate host" | `Workflows/PostExEnum.md` |
| **TrackCredentials** | "found credentials", "found password", "found hash" | `Workflows/TrackCredentials.md` |
| **PivotSetup** | "pivot", "tunnel", "proxychains", "lateral movement" | `Workflows/PivotSetup.md` |
| **NextSteps** | "what now", "suggest next", "what should I try" | `Workflows/NextSteps.md` |

## State Files (Per Engagement)

```
~/.claude/engagements/{name}/state/
├── access.json         # All current access levels per host
├── credentials.json    # All found credentials (encrypted)
├── network-map.json    # Internal network topology
├── pivot-chain.json    # Active tunnels and proxychains config
└── loot/               # Organized collected files
    ├── hashes/
    ├── configs/
    ├── keys/
    └── tokens/
```

## Post-Ex Checklists

- **Linux**: `Config/PostExLinux.json`
- **Windows**: `Config/PostExWindows.json`
- **Privesc paths**: `Config/PrivescPaths.json`

## Suggestion Engine Logic

Based on current access level and host OS:
1. If user-level → suggest privesc (check sudo, SUID, kernel, services)
2. If root/SYSTEM → suggest credential harvesting (hashes, SSH keys, configs)
3. If on AD domain → suggest lateral movement (PTH, delegation, ACLs)
4. If multiple hosts → suggest network mapping + credential reuse testing
5. Always → document, screenshot, collect evidence
