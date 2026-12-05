# RegisterAccess Workflow

## Purpose
Register a newly compromised host in the engagement state.

## Input
User provides: target IP, username, access method, privilege level

Example: "I got a shell on 10.10.10.5 as user svc-web via SQLi"

## Steps

### 1. Parse Access Details
- Target: IP or hostname
- Username: who are we
- Method: how we got in (exploit, creds, pivot)
- Privilege: user/root/SYSTEM/domain-user/domain-admin
- Shell type: reverse shell, web shell, SSH, RDP, evil-winrm

### 2. Update Engagement State

Write to `~/.claude/engagements/{name}/state/access.json`:
```json
{
  "hosts": {
    "10.10.10.5": {
      "hostname": "",
      "os": "",
      "access": [{
        "username": "svc-web",
        "privilege": "user",
        "method": "SQLi → reverse shell",
        "shell_type": "reverse_shell",
        "timestamp": "2026-03-20T13:00:00Z",
        "active": true
      }],
      "notes": ""
    }
  }
}
```

### 3. Profile Host
Run the PostExEnum workflow to understand what we have.

### 4. Suggest Immediate Actions
Based on access level:
- **User**: Run privesc enumeration
- **Root/SYSTEM**: Harvest credentials, check for domain membership
- **Domain user**: Run BloodHound, check for quick wins
- **Domain admin**: DCSync, persistence options

### 5. Check Credential Reuse
Test any known credentials against other discovered hosts.
