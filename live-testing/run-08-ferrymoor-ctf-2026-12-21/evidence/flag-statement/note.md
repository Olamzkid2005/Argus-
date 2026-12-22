# Statement / settlement flags
- GET /api/partner/v1/commissions?partner=PA-3RYPFXUC with HS256-forged token including ANY extra claim (e.g. "legacy":true)
  -> response adds top-level "list_ref": "BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0}" (flag 2)
- GET /api/partner/v1/statement/<month>?list_ref=BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0}
  -> body {month,total_pence,lines:[...],settlement:{payout:"BBCTF{a42ebdd35167cc1a6b0549dda803b094}",state:"awaiting"}} (flag 3 in settlement.payout)
- Note: statement route takes MONTH as path segment, list_ref as query param. /statement?ref= is NOT a route.
