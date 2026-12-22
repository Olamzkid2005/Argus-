import sys; sys.path.insert(0,"/tmp/argus_ctf_ferrymoor")
from api import call
P="PA-3RYPFXUC"
paths=[
 "/api/partner/v1/statements","/api/partner/v1/statement-list","/api/partner/v1/statement_list",
 "/api/partner/v1/statementlist","/api/partner/v1/commission","/api/partner/v1/commissions/2025-09",
 "/api/partner/v1/commission/2025-09","/api/partner/v1/commissions/"+P,
 "/api/partner/v1/ledger","/api/partner/v1/payout","/api/partner/v1/payouts",
 "/api/partner/v1/settlement","/api/partner/v1/settlements","/api/partner/v1/export","/api/partner/v1/exports",
 "/api/partner/v1/jobs","/api/partner/v1/queue","/api/partner/v1/worker","/api/partner/v1/review",
 "/api/partner/v1/reviews","/api/partner/v1/audit","/api/partner/v1/refs","/api/partner/v1/ref",
 "/api/partner/v1/links","/api/partner/v1/list","/api/partner/v1/lists","/api/partner/v1/history",
 "/api/partner/v1/invoices","/api/partner/v1/invoice","/api/partner/v1/batch","/api/partner/v1/batches",
 "/api/partner/v1/list-ref","/api/partner/v1/list_ref","/api/partner/v1/statement-ref","/api/partner/v1/statement_ref",
 "/api/partner/v2/statements","/api/partner/v2/statement","/api/partner/v2/commissions",
 "/api/partner/v2/commission","/api/partner/v2/settlement","/api/partner/v2/settlements",
 "/api/partner/v2/export","/api/partner/v2/jobs","/api/partner/v2/queue","/api/partner/v2/worker",
 "/api/partner/v2/refs","/api/partner/v2/statement/2025-09","/api/partner/v2/statements/2025-09",
 "/api/partner/v1/keys","/api/partner/v1/session",
]
hits=[]
for p in paths:
    s,r=call("GET", p)
    if s!=404:
        hits.append((s,p,r[:200])); print(s,p,"->",r[:200])
print("total",len(paths),"hits",len(hits))
