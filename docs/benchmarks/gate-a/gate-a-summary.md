# Gate A feature-usage evidence — ENG-GATE-A-LAB

- Target: `http://127.0.0.1:5011` (authorized local lab)
- Operator approval: `gate-a-operator`
- Flow id: `gen-transfer-amount-717e7d4988`
- Objective: `amount_validation`
- Execution id: `flow:gen-transfer-amount-717e7d4988`
- Flow definition sha256: `89bac7ea39e6b891e02f4992da33715f57d2b70cb26dff36218fd8944739ce10`
- Evidence file: `../docs/benchmarks/gate-a/flow-evidence.json`
- Evidence sha256: `3c223632030ae703a44f78b66581c29ab1739352295f53a05ddc3bcdbd931f90`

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
  "finding_id": "336b1201-4ad9-4785-8553-eaa7e6f4546c",
  "evidence_refs": [
    "3b7ada71b14ec6f08dcb952e92544f8873dc1aaccfccd27b061ca4c95dd23e1f"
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
    "created_at": "2026-12-20T17:39:28.326733+00:00",
    "updated_at": "2026-12-20T17:39:28.327718+00:00"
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
