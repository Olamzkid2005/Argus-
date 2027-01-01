# Verification Doctrine — Redaction Artifacts (R9 / F8)

## Secret-shaped literals in tool output may be redaction artifacts

Tooling that captures or prints command output can replace a value with a
secret-shaped placeholder (for example `***` or a token-shaped mask) even when
the underlying bytes were benign. A secret-shaped literal in tool output is
therefore **not proof of a secret**. Before raising or dismissing a secret
finding:

1. Do not trust the rendered substring.
2. Confirm with the raw bytes: `od -c <file>`, a hex dump, or a charcode probe
   over the exact bytes at the reported offset.
3. Record the byte-level evidence with the finding.

Substring matching on tool output is not evidence of a credential leak.

## Precedent from this audit

The read-only Argus audit produced two redaction false positives. Both were
resolved by checking the raw bytes (charcode-verified as benign):

- `Argus-Tui/packages/opencode/src/argus/cli.ts:443` — the `passphrase` value
  read from `argv.passphrase` looked like a credential literal in rendered tool
  output; byte inspection showed it was a benign variable reference, not a
  secret.
- `Argus-Tui/packages/opencode/src/argus/workflow-runner.ts:1960` — the
  `defaultCreds`/credential role map looked like embedded credentials in
  rendered tool output; byte inspection showed it was a benign role-map
  reference, not a secret literal.

The same rule applies in reverse: an empty secret scan is not proof of
cleanliness. A zero-finding, zero-evidence assessment is `INCONCLUSIVE`, not
`clean` (see the report renderer's R3 outcome semantics).

No code change accompanies this section.
