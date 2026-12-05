---
name: cloud-audit
description: "Use when auditing a cloud account's security configuration \u2014 AWS, Azure, or GCP misconfigurations, public storage, over-permissive IAM, open security groups. Runs Prowler read-only against stored credentials and triages the report by severity."
version: "1.0.0"
license: Apache-2.0
metadata:
  category: cloud-identity
  phase: "Cloud audit"
  gated: false
  key_tools: "Prowler"
---

# Cloud Audit

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


> **Runtime: portable (agentskills.io).** Prefer the f0_pentest MCP tool servers when wired — `f0-recon` (nmap/httpx/subfinder), `f0-web` (nuclei/surface), `f0-ad-enum` (netexec reads), `f0-entra` (Entra ID reads), `f0-report` (findings store, CVSS, reporting); fall back to the documented CLI commands when MCP is unavailable. `<active-engagement>` is the engagement folder recorded in `~/.f0pentest/engagements/active` (or `~/.claude/engagements/active`). Active scope: `<active-engagement>/scope.yaml`. Write outputs to the engagement's numbered subfolders. Discipline for small local models: one tool at a time, never fabricate IDs or output, relay posture findings instead of retrying.

## MCP Tools

When the f0_pentest MCP servers are wired, prefer these tools for this skill's work (fall back to the CLI commands below when unwired):

- `audit_aws` (f0-cloud)
- `audit_azure` (f0-cloud)
- `audit_gcp` (f0-cloud)
- `parse_cloud_report` (f0-cloud)
- `list_cloud_findings` (f0-cloud)


CLOUD IDENTITY phase. Audit a cloud account's security configuration — AWS, Azure, or GCP —
for misconfigurations: public storage, over-permissive IAM, open network/security groups, and
other failed hardening checks. Read-only: every tool reads existing configuration, nothing is
changed or remediated.

## When to Use

- When a cloud account/subscription/project is in scope and needs a security configuration
  audit.
- When asked to "audit this AWS account", "check this Azure subscription", "review this GCP
  project's IAM/storage/network posture", or to triage a cloud audit report already on disk.

## Quick Reference

| Tool                   | Role |
| ---------------------- | ---- |
| `audit_aws`             | Run Prowler against an AWS account (read-only) |
| `audit_azure`           | Run Prowler against an Azure subscription (read-only) |
| `audit_gcp`             | Run Prowler against a GCP project (read-only) |
| `parse_cloud_report`    | Read a saved report offline, including informational checks |
| `list_cloud_findings`   | Read only the more serious failed checks from a saved report |

Look for: public buckets/storage, over-permissive IAM roles/policies, open security groups /
network rules, and other failed hardening checks the audit reports.

## Procedure

1. **Scope first.** Confirm the account ID / subscription ID / project ID is in scope before
   calling any `audit_*` tool. A cloud account is shared infrastructure — be precise about which
   one is authorized.
2. **Confirm a credential exists.** A credential reference for this account must already be
   stored in `06-credentials/`. If none exists, stop and ask the operator to add one rather than
   guessing a `cred_ref`.
3. **Run the audit.** Call the tool matching the provider — `audit_aws`, `audit_azure`, or
   `audit_gcp` — with the account/subscription/project ID and the `cred_ref`. This is read-only
   and can take several minutes; it writes a full report into the engagement and returns a short
   summary plus the worst failed checks.
4. **Handle a timeout.** If the tool reports a timeout with a partial report saved, call
   `parse_cloud_report` (leave `path` empty to use the most recent report) to read what was
   captured before the timeout, rather than treating the run as a failure.
5. **Triage by severity.** Call `list_cloud_findings` with `severity_min=high` (leave `path`
   empty to use the most recent report) to pull the checks worth acting on first. Widen to
   `severity_min=medium` or `low` only if the operator wants a fuller picture. Use
   `parse_cloud_report` instead for informational checks — `list_cloud_findings` never returns
   them.
6. **Record confirmed issues.** Write up each confirmed finding (resource, check, severity,
   remediation) for the report. Re-read the saved report to double-check a result — don't
   re-run the audit tool.

## Pitfalls

- **Cloud accounts are shared infrastructure.** Confirm scope on the exact account/subscription/
  project ID before auditing — an audit reads real infrastructure, not a local test.
- **Credentials are resolved server-side.** Never ask for or handle a raw key, secret, or key
  file — only the `cred_ref` name reaches the model.
- **A timeout is not a failure.** Check for a partial report with `parse_cloud_report` before
  reporting the audit as failed.
- **`severity_min` has no `info` option.** Informational checks are reachable only through
  `parse_cloud_report`; `list_cloud_findings` is for triage, not a full listing.

## Verification

- Every finding cites an in-scope account/subscription/project, a resource, and a severity.
- No raw credential value appears anywhere in the writeup — only the `cred_ref`.
- If the audit timed out, the partial report was read before being called a failure.
