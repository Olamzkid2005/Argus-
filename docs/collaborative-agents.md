# Collaborative Recursive Agent Configuration

Argus enforces recursive delegation limits centrally for both Blitz mode and
free conversation mode. The limits are exposed through the existing `/config`
slash command (interactive overlay and `--cli` listing).

## Configuration keys

| Key | Default | Validation | Meaning |
|---|---:|---|---|
| `delegation.max_depth` | `3` | integer 0–10; negative values rejected | Maximum delegation depth below the root agent (root depth is 0). Level 3 agents cannot create children at the default. |
| `delegation.max_direct_children` | `5` | integer 1–50; 0/negative rejected | Maximum direct children each individual agent may create. Applies per agent, not globally. |

Environment overrides (highest precedence):

- `ARGUS_DELEGATION_MAX_DEPTH`
- `ARGUS_DELEGATION_MAX_DIRECT_CHILDREN`

Resolution order: environment → `$ARGUS_DELEGATION_CONFIG` → project
`argus.config.yaml` → user `~/.argus/config.yaml` → worker
`install/config/argus_config.yaml` → defaults. Limits are re-read per
delegation request, so a `/config` change takes effect immediately.

## Usage

In the TUI:

```
/config
/config delegation
```

Select `Max delegation depth` or `Max direct children`, choose a value with
Tab, and press Enter to save. `--cli` prints the effective values and their
source.

Lowering a limit never destroys existing sessions or hierarchy records. It only
prevents agents at or beyond the new limit from delegating further.

Configuration YAML example (`argus.config.yaml` or `~/.argus/config.yaml`):

```yaml
delegation:
  max_depth: 3
  max_direct_children: 5
```

## Runtime guarantees

- Every delegation goes through `agent.collaboration.authority.DelegationAuthority`.
- Depth and direct-child counts are computed from persisted rows inside one
  `BEGIN IMMEDIATE` transaction; caller-supplied limits are ignored.
- Child scope and tool authorization can only narrow the parent's authorization.
- Children cannot escape the engagement boundary; cross-engagement messaging
  and discovery queries are refused.
- Shared discoveries persist in the collaboration store and are exposed through
  the existing `SwarmMemory` API (`publish_discovery`, `query_discoveries`,
  `update_discovery_status`, `discovery_conflicts`).
- Every agent has an individual context in the hierarchy store; messages are
  durable and only acknowledged explicitly.
