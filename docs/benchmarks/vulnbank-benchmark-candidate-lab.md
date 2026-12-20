# VulnBank checklist benchmark — ENG-VB-LAB-CANDIDATE

- Target: `http://127.0.0.1:5011`
- Checklist: `/Users/mac/Documents/Argus-/.worktrees/argus-investigation-effectiveness/live-testing/vulnbank-gap-checklist.json` (sha256 `78cd10b5d41ba581…`)
- Operator approval: `benchmark-operator`
- Generated: 2026-12-20T17:39:53.631403+00:00
- Feature flags: {"application_model": true, "flow_generation": true, "planner_integration": true, "target_governor": true, "time_accounting": true}

## Matrix counts

| Outcome | Count |
|---|---:|
| Verified | 19 |
| Detected (not verified) | 0 |
| Missed | 0 |
| Not assessable / not executed | 32 |

- Verified items: VB-BOLA-002, VB-BOLA-003, VB-BOLA-004, VB-BOLA-005, VB-BOPLA-001, VB-MASS-002, VB-MASS-003, VB-TXN-001, VB-TXN-002, VB-TXN-003, VB-TXN-004, VB-TXN-005, VB-TXN-006, VB-TXN-007, VB-TXN-008, VB-RACE-001, VB-RACE-002, VB-RACE-003, VB-RESET-002
- Detected but unverified: none
- Missed: none
- Not executed: 32 item(s)
- Not assessable: none
- Inconclusive: none
- Requests made: 104
- Rate-limit incidents: 0
- Wall-clock: 10.271s

## Checklist by checklist

| Item | Class | Selected | Executed | Evidence | Verified | Outcome | Reason |
|---|---|---|---|---|---|---|---|
| VB-BOLA-001 | BOLA | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-BOLA-002 | BOLA | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-BOLA-003 | BOLA | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-BOLA-004 | BOLA | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-BOLA-005 | BOLA | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-BOLA-006 | BOLA | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-BOPLA-001 | BOPLA | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-BOPLA-002 | BOPLA | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-BOPLA-003 | BOPLA | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-BOPLA-004 | BOPLA | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-MASS-001 | Mass assignment | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-MASS-002 | Mass assignment | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-MASS-003 | Mass assignment | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-001 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-002 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-003 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-004 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-005 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-006 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-007 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-TXN-008 | Transaction logic | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-RACE-001 | Race conditions | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-RACE-002 | Race conditions | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-RACE-003 | Race conditions | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-RESET-001 | Weak password reset | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-RESET-002 | Weak password reset | yes | yes | yes | yes | verified | verified proof collected by the flow engine |
| VB-RESET-003 | Weak password reset | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SESS-001 | Session weaknesses | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SESS-002 | Session weaknesses | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SESS-003 | Session weaknesses | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SESS-004 | Session weaknesses | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-CSRF-001 | CSRF | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-CSRF-002 | CSRF | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-UPLOAD-001 | Upload vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-UPLOAD-002 | Upload vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-UPLOAD-003 | Upload vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-UPLOAD-004 | Upload vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-TRAV-001 | Path traversal | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-TRAV-002 | Path traversal | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-GQL-001 | GraphQL authorization | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-GQL-002 | GraphQL authorization | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-AI-001 | AI security | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-AI-002 | AI security | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-AI-003 | AI security | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-RATE-001 | Rate limiting | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-RATE-002 | Rate limiting | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SRC-001 | Source-level vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SRC-002 | Source-level vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SRC-003 | Source-level vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SRC-004 | Source-level vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| VB-SRC-005 | Source-level vulnerabilities | no | no | no | no | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
