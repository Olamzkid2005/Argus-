# Gate A feature-usage evidence — ENG-GATE-A-LAB

- Target: `http://127.0.0.1:5011` (authorized local lab)
- Operator approval: `gate-a-operator`
- Flow id: `gen-transfer-amount-717e7d4988`
- Objective: `amount_validation`
- Execution id: `flow:gen-transfer-amount-717e7d4988`
- Flow definition sha256: `89bac7ea39e6b891e02f4992da33715f57d2b70cb26dff36218fd8944739ce10`
- Evidence file: `../docs/benchmarks/gate-a/flow-evidence.json`
- Evidence sha256: `a7126894ac71ef2d8b478b4873184ca41ad404140e54f0d1e4149bf800aacd8a`

## Scope

- Entry point: `investigate_business_flows` called directly.
- Outer assessment entry point (`_run_scan_with_fallback`): not exercised.
- The application model is built by the script from three recorded lab observations.
- The script makes three observation requests before approval; the zero-request result applies only to the blocked first generated-flow pass.

## Execution chain

| Position | Event | Flow id | Execution id | Result |
|---:|---|---|---|---|
| 2 | planner_decision | `` | `` |  |
| 3 | business_flow_engine_selected | `` | `` |  |
| 4 | flow_generated | `gen-transfer-amount-717e7d4988` | `` |  |
| 5 | flow_validated | `gen-transfer-amount-717e7d4988` | `` |  |
| 7 | operator_approval_recorded | `gen-transfer-amount-717e7d4988` | `` |  |
| 2 | planner_decision | `` | `` |  |
| 3 | business_flow_engine_selected | `` | `` |  |
| 4 | flow_generated | `gen-transfer-amount-717e7d4988` | `` |  |
| 5 | flow_validated | `gen-transfer-amount-717e7d4988` | `` |  |
| 13 | flow_scheduled | `gen-transfer-amount-717e7d4988` | `` |  |
| 14 | flow_execution_completed | `gen-transfer-amount-717e7d4988` | `flow:gen-transfer-amount-717e7d4988` |  |
| 15 | evidence_captured | `gen-transfer-amount-717e7d4988` | `flow:gen-transfer-amount-717e7d4988` |  |
| 16 | verification_recorded | `gen-transfer-amount-717e7d4988` | `flow:gen-transfer-amount-717e7d4988` | reproduced |

- Chain ordered as required: **True**
- Events in timeline: 17
- Traceable flow ids: gen-transfer-amount-717e7d4988
- Traceable execution ids: flow:gen-transfer-amount-717e7d4988

## Finding and verification

```json
{
  "title": "Business rule violated by gen-transfer-amount-717e7d4988 step invalid-amount",
  "type": "BUSINESS_FLOW_ABUSE",
  "severity": "HIGH",
  "endpoint": "http://127.0.0.1:5011/api/transfer",
  "proof_status": "reproduced",
  "verification_status": "confirmed",
  "verification_contract_id": "business-flow-abuse",
  "verifier_id": "security_verification.flows.verify_flow_result",
  "finding_id": "3b83b6a7-7cfa-442e-a223-3ad1356edfa1",
  "evidence_refs": [
    "cf9f98fc3030472f70b4b3b1307ee66c89e1908ff1bcde040d3afc916ce03850"
  ]
}
```

## Specialist hypothesis state

```json
{
  "registered_key": "a7191670eeffe394b270a93c",
  "deduplicated": true,
  "record": {
    "key": "a7191670eeffe394b270a93c",
    "claim": "Transfer accepts negative amounts",
    "status": "rejected",
    "reason": "Gate A controlled rejection for dedup evidence",
    "evidence_refs": [
      "flow:gen-transfer-amount-717e7d4988"
    ],
    "actor": "",
    "resource": "business_flow_abuse",
    "endpoint": "127.0.0.1/api/transfer",
    "state": "",
    "assumptions": "",
    "contexts": [
      "7b5a8665e4fe1195d643",
      "3cded93cb88b69f275a5"
    ],
    "seen_contexts": [
      {
        "evidence_refs": [
          "flow:gen-transfer-amount-717e7d4988"
        ],
        "actor": "",
        "resource": "",
        "endpoint": "127.0.0.1/api/transfer",
        "state": "",
        "assumptions": ""
      },
      {
        "evidence_refs": [
          "flow:gen-transfer-amount-717e7d4988"
        ],
        "actor": "",
        "resource": "business_flow_abuse",
        "endpoint": "127.0.0.1/api/transfer",
        "state": "",
        "assumptions": ""
      }
    ],
    "reconsiderations": [],
    "agents": [
      "business_flow_engine"
    ],
    "created_at": "2026-12-20T19:50:18.863807+00:00",
    "updated_at": "2026-12-20T19:50:18.864819+00:00"
  },
  "snapshot": {
    "engagement_id": "ENG-GATE-A-LAB",
    "schema_version": 1,
    "record_count": 1,
    "status_counts": {
      "rejected": 1
    },
    "deduplicated": 0,
    "reconsidered": 0,
    "refused_dispatch": 1,
    "rejected": [
      {
        "claim": "Transfer accepts negative amounts",
        "reason": "Gate A controlled rejection for dedup evidence",
        "endpoint": "127.0.0.1/api/transfer"
      }
    ]
  }
}
```

## Adaptive transport events observed during the run

- Events captured: 4
  - response_classified host=127.0.0.1 status=200 classification=success
  - response_classified host=127.0.0.1 status=200 classification=success
  - response_classified host=127.0.0.1 status=200 classification=success
  - response_classified host=127.0.0.1 status=200 classification=success
