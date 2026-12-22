import json, urllib.request, urllib.error, time, sys
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
def req(path,method="GET"):
    h={"Accept":"application/json","User-Agent":"argus/1.0","Authorization":"Bearer "+ptok}
    r=urllib.request.Request(BASE+path,headers=h,method=method)
    try:
        with urllib.request.urlopen(r,timeout=15) as resp: return resp.status,resp.read().decode()
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
    except Exception as e: return -1,str(e)
words=["settlements","settlement","payouts","payout","invoices","invoice","summary","balance","ledger","transactions","activity","documents","download","report","admin","me","whoami","debug","introspect","refresh","token","issue","all","list","partners"]
for w in words:
    p="/api/partner/v1/"+w
    s,b=req(p)
    if s!=404: print(s,p,b[:130],flush=True)
    time.sleep(1.6)
print("done")
