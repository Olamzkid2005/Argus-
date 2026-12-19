# Business-flow DSL

Flow files are declarative JSON. The engine executes no code from a flow file.
Every run is lab-only, scope-checked, approval-bound and capped.

Templates live in `argus-workers/flows/templates/` in one directory per domain:

```
flows/templates/
  banking/
  ecommerce/
  generic/
  saas/       # when added
  booking/    # when added
```

`argus business-flows flows --domain banking` lists one domain.
`--tag <tag>` filters by a declared tag. Both add `domain` and `tags` to the
`--json` output.

## Flow keys

| Key | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Stable id, `[A-Za-z0-9][A-Za-z0-9._-]{0,79}` |
| `name` | yes | Short title |
| `steps` | yes | Non-empty list of steps |
| `identities` | yes | Role -> identity mapping used to resolve sessions |
| `domain` | no | Domain pack name, e.g. `banking`, `ecommerce` |
| `tags` | no | List of non-empty strings used by `--tag` |
| `limits` | no | Request, attempt and sampling caps |
| `control` | no | Read-only control steps run before the flow |
| `cleanup` | no | Steps run after the flow, even when no finding occurs |
| `lab_only` | yes | Must be `true` |
| `target` | no | Default target base URL |
| `expected_rule` | no | Human-readable rule the flow checks |
| `regression_item_id` | no | Regression matrix id |
| `variables` | no | Static values used as `{{name}}` in requests |

Unknown keys are rejected.

## Limits

Lowering a limit is allowed. Values above the hard cap are rejected.

| Limit | Default | Hard cap |
| --- | --- | --- |
| `max_requests` | 20 | 24 |
| `max_attempts` | 6 | 12 |
| `max_parallel` | 3 | 4 |
| `max_number` | 1,000,000 | 1,000,000 |
| `max_amount_cents` | 1,000,000 | 1,000,000 |
| `max_samples` | 6 | 10 |

`max_number` caps every numeric value in a JSON, form or query request.
`max_amount_cents` is kept for banking templates. When a flow sets it and not
`max_number`, the lower value also caps all numbers.

## Steps

| Key | Meaning |
| --- | --- |
| `name` | Step name |
| `identity` | Role from `identities` |
| `request` | `{method, path, json, form, query, headers}` |
| `readback` | `{identity, method, path, json_path}`; method must be safe |
| `rule` | Rule to judge the observed state |
| `variation` | Values to substitute into the request |
| `concurrency` | Duplicate requests sent together (bounded by `max_parallel`) |
| `extract` | Map of capture name -> response path (see below) |
| `approval_required` | Reserved |
| `cleanup` | Reserved |

Paths must be relative to the target. Absolute URLs and `..` are rejected.
Read-back proves state. A 2xx response with no state change is never a finding.
Unreadable state is inconclusive.

## Variables and captures

Static flow values go in `variables`. Use them as `{{name}}` in paths,
JSON, query, form and headers:

```json
"variables": {"product_id": "SKU-1001", "quantity": 1},
"steps": [{
  "name": "create-order",
  "identity": "buyer",
  "request": {
    "method": "POST",
    "path": "/api/orders",
    "json": {"product_id": "{{product_id}}", "quantity": "{{quantity}}"}
  },
  "extract": {"order_id": "json.order.id"}
}, {
  "name": "read-order",
  "identity": "buyer",
  "request": {"method": "GET", "path": "/api/orders/{{captured.order_id}}"},
  "readback": {"path": "/api/orders/{{captured.order_id}}", "json_path": "status"},
  "rule": {"kind": "forbidden_value", "forbidden_values": ["shipped"]}
}]
```

- A whole-string placeholder keeps the value type. Mixed text is converted
  to a string.
- `extract` runs on every response of its step and stores values as
  `captured.<name>`. Supported specs: `status`, `header.<name>`,
  `json.<path>` and `body.<path>`.
- A placeholder must use a declared variable, or a capture from an earlier
  step. Validation rejects unknown placeholders before any request is sent.
- A read-back may use a capture from the same step. The before read-back
  stays unreadable when the capture does not exist yet.

## Variations

```json
"variation": {
  "kind": "values",
  "target": "json",
  "field": "items[0].quantity",
  "values": [-1, 0, 999999]
}
```

- `target` is `json`, `query`, `form`, `headers` or `path` (default
  `json`). For `path`, the variation value is the whole relative path and
  `field` is not used. Path values must stay relative; absolute URLs and
  `..` are rejected.
- `field` accepts dotted paths and list indexes: `discount.code`,
  `items[0].quantity`.
- `values` gives explicit values. `kind` gives a bounded generator:
  - `values` - explicit `values` list
  - `boundary`, `amount` - negative control, zero and the numeric cap
  - `number_range` - `min`, `max`, `step`, `count`
  - `sequence` - `pattern` with `{i}` or `{i:04d}`, `count`, `start`
  - `random_sample` - `min`, `max`, `count`; fixed seed per range
  - `null`, `type_confusion` - odd types for the field
  - `duplicate` - repeat `control_value` `count` times
  - `append` - append each `values` entry to the list at `field`
  - `recipient`, `currency`, `extra_fields`, `card_sample`,
    `bill_sample`, `reference_sample`, `pin_sample` - banking aliases
- Sampling is bounded by `max_samples`, `max_attempts` and the engine cap.

## Rules

| Kind | Checks |
| --- | --- |
| `expected_status` | Response status must be one of `expected_status` (int or list) |
| `forbidden_value` | Read-back value must not equal any `forbidden_values` entry (required) |
| `forbidden_transition` | Accepted status must not change state |
| `forbidden_state` | Read-back value must not match `forbidden_values` or `forbidden_contains` |
| `forbidden_delta` | Absolute change must not exceed `max_delta` |
| `predictable_sequence` | Consecutive read-back values must not be predictable |

`accepted_statuses` lists statuses that count as accepted, default
`200,201,202,204`. An unknown rule kind blocks the flow as unsupported.

## Approvals and lab policy

- `lab_only` must be `true`. The target must be recorded with
  `argus business-flows lab-approve`.
- A flow with any state-changing step needs a recorded approval for the exact
  flow hash and target: `argus business-flows flow-approve <engagement> <flow>
  --target <url> --approved-by <name>`. Changing the flow invalidates it.
- Identity sessions come from the engagement store. Missing sessions block the
  flow; it never runs anonymously.
- `cleanup` steps run after the flow to restore lab state.

## Authoring rules

1. Declare the domain and tags.
2. Declare every limit you need, at or below the hard cap.
3. Use `readback` and a state-based rule. A status code alone is not proof.
4. Put app ids and labels in `variables`. Use `extract` for values that only
   exist at run time.
5. Prefer explicit `values` over generators so the test is repeatable.
6. Keep paths relative and the target lab-only.
7. Add a `cleanup` step when a step can leave state behind.
8. Run `argus business-flows flows --domain <domain>` and a dry run before an
   approved run.
