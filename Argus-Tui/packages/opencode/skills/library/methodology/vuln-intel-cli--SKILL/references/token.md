# Token Management

Manage API tokens for the VulnCheck account.

## List

```bash
vulncheck token list --json                      # clean JSON array, no info-line prefix
vulncheck token list --json --limit 20 --page 2  # server-side pagination
vulncheck token list --json --all                # auto-paginate through every page
```

## Create — safe secret handling

The default `--json` shape is **safe by default**: the token payload does NOT include the secret. Instead, `token_on_stderr: true` and the actual token is printed on its own line on **stderr**. This way `> file.json` capture never contains the secret.

```bash
vulncheck token create "ci-runner" --json                     # secret on stderr
vulncheck token create "ci-runner" --json 2> secret.txt       # secret to file, JSON on stdout
```

**Example stdout:**
```json
{"schema_version": 1, "id": "tok_abc123", "label": "ci-runner", "token_on_stderr": true}
```

**Example stderr:**
```
vc_a1b2c3d4e5f6...
```

**Opt in to token in JSON** — only use if you own the redirection and understand the leak surface (shell history, `tee`, CI logs, etc.). **Never use this flag in agentic contexts** — Claude's Bash tool captures stdout, so the secret lands in the conversation and potentially in Anthropic's logs. The default stderr behavior is intentionally safe for agent use.

```bash
vulncheck token create "ci-runner" --json --allow-token-on-stdout
# {"schema_version":1, "id":"tok_...", "label":"ci-runner", "token":"vc_..."}
```

## Remove

```bash
vulncheck token remove <token-id> --json
# {"id":"tok_...", "removed": true}
```

## Browse (interactive)

```bash
vulncheck token browse    # requires TTY; refuses under --no-interactive
```
