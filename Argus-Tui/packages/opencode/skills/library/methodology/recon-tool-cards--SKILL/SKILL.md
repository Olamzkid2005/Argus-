---
name: whatweb-scan
description: "Technology fingerprinting and web application identification using WhatWeb. Detects CMS, frameworks, server software, JavaScript libraries. Aggression levels 1-4. Use when asked to identify technologies on a website."
argument-hint: "[<target-url>] [--aggression 1-4]"
user-invocable: true
allowed-tools: ["Bash", "Read", "Glob", "Grep"]
---

# WhatWeb Scan — Technology Fingerprinting

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Identify web technologies, CMS platforms, frameworks, and server software using WhatWeb.

**Decision Loop**: Out-of-Loop at level 1 (passive), In-the-Loop at level 3-4 (aggressive)

## Safety

| Aggression Level | Behavior | Approval |
|-----------------|----------|----------|
| 1 (Stealthy) | Single HTTP request | Not required |
| 2 (Unused) | Not used | — |
| 3 (Aggressive) | Multiple requests, follow links | Required |
| 4 (Heavy) | Many requests, test all plugins | Required — may trigger alerts |

For level 3-4, confirm with user before scanning.

## Arguments

Parse the user's input for:
- `<target-url>` — URL to fingerprint (REQUIRED)
- `--aggression` — Aggression level 1-4 (default: 1)

## Execution

```bash
# Single target
whatweb -a <aggression> --log-json=/tmp/whatweb-output.json "<target-url>" 2>&1 | tee /tmp/whatweb-console.txt

# Multiple targets from file
whatweb -a <aggression> --log-json=/tmp/whatweb-output.json -i /tmp/targets.txt 2>&1

# With verbose output
whatweb -a <aggression> -v --log-json=/tmp/whatweb-output.json "<target-url>" 2>&1
```

## Output Format

Parse the WhatWeb output and present:

````markdown
## ผลการสแกน WhatWeb (WhatWeb Scan Results)

### ข้อมูลเป้าหมาย (Target Info)
- **เป้าหมาย (Target)**: `<target-url>`
- **ระดับ (Aggression)**: 1 (Stealthy)
- **เวลา (Time)**: <timestamp>

### เทคโนโลยีที่ตรวจพบ (Detected Technologies)

| Category | Technology | Version | Details |
|----------|-----------|---------|---------|
| Web Server | Apache | 2.4.52 | Ubuntu |
| CMS | WordPress | 6.4.2 | — |
| Language | PHP | 8.1.2 | — |
| JavaScript | jQuery | 3.7.1 | — |
| CSS Framework | Bootstrap | 5.3.2 | — |
| CDN | Cloudflare | — | — |
| Analytics | Google Analytics | GA4 | — |

### เซิร์ฟเวอร์ (Server Details)
- **HTTP Server**: Apache/2.4.52 (Ubuntu)
- **X-Powered-By**: PHP/8.1.2
- **Cookies**: PHPSESSID (HttpOnly: No, Secure: No)
- **Headers**: X-Frame-Options: SAMEORIGIN

### ความเสี่ยงจากเทคโนโลยี (Technology Risks)

| Technology | Risk | Note |
|-----------|------|------|
| PHP 8.1.2 | MEDIUM | End of security support |
| jQuery 3.7.1 | LOW | Check for known XSS |
| Missing HSTS | MEDIUM | No Strict-Transport-Security |

### สรุป (Summary)
- เทคโนโลยีที่พบ (Technologies found): X
- เว็บเซิร์ฟเวอร์ (Web server): Apache/2.4.52
- CMS: WordPress 6.4.2
- ภาษา (Language): PHP 8.1.2

### คำแนะนำถัดไป (Next Steps)
1. Run `/nuclei-scan <target> --mode full` to test for CMS-specific vulnerabilities
2. Run `/nikto-scan <target>` for web server misconfigurations
3. Check technology versions against CVE databases
4. Run `/nmap-scan <target>` for port-level service detection
````

## Batch Scanning

For scanning multiple subdomains from subfinder:
```bash
# Feed subfinder results into whatweb
cat /tmp/subfinder-output.txt | while read sub; do echo "http://$sub"; done > /tmp/whatweb-targets.txt
whatweb -a 1 --log-json=/tmp/whatweb-batch.json -i /tmp/whatweb-targets.txt
```

## Error Handling

- If whatweb not found: "WhatWeb is not installed. Install with: `sudo apt install whatweb`"
- If connection refused: "Cannot connect to target. Verify the URL."
- If redirect: "Target redirects to <new-url>. Follow redirect? [y/N]"
