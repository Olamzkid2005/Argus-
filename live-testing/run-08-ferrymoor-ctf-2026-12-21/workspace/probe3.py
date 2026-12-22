import json, urllib.request, urllib.error, time, os
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
sess=open("/tmp/argus_ctf_ferrymoor/session_token.txt").read().strip()
def req(method,path,token=None):
    h={"Accept":"application/json","User-Agent":"argus/1.0"}
    if token: h["Authorization"]="Bearer "+token
    r=urllib.request.Request(BASE+path,headers=h,method=method)
    try:
        with urllib.request.urlopen(r,timeout=30) as resp: return resp.status,resp.read().decode()
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
    except Exception as e: return -1,str(e)

paths=["/api/partner/v1","/api/partner/v1/profile","/api/partner/v1/quotes","/api/partner/v1/bookings",
"/api/partner/v1/messages","/api/partner/v1/statements","/api/partner/v1/settlements","/api/partner/v1/statement",
"/api/partner/v1/export","/api/partner/v1/documents","/api/partner/v1/history","/api/partner/v1/partners",
"/api/partner/v1/partner","/api/partner/v1/me","/api/partner/v1/tokens","/api/partner/v1/webhooks",
"/api/partner/v1/config","/api/partner/v1/debug","/api/partner/v1/health"]
print("== route enum (valid partner token) ==")
for p in paths:
    s,b=req("GET",p,ptok)
    if s!=404: print(s,p,"->",b[:140])
    time.sleep(0.3)
print("== statement auth semantics ==")
for tok,lab in [(ptok,"ptok"),(sess,"sess"),(None,"none")]:
    for p in ["/api/partner/v1/statement","/api/partner/v1/statement/","/api/partner/v1/statement/nope","/api/partner/v1/statement?list_ref=nope"]:
        s,b=req("GET",p,tok)
        print(lab,p,s,b[:140])
        time.sleep(0.25)
