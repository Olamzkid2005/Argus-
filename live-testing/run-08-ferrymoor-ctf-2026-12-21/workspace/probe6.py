import json, urllib.request, urllib.error, time
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
def req(method,path,token=None,data=None,raw=None,ct="application/json"):
    h={"Accept":"application/json","User-Agent":"argus/1.0"}
    if token: h["Authorization"]="Bearer "+token
    body=None
    if data is not None: body=json.dumps(data).encode(); h["Content-Type"]=ct
    if raw is not None: body=raw.encode() if isinstance(raw,str) else raw; h["Content-Type"]=ct
    r=urllib.request.Request(BASE+path,data=body,headers=h,method=method)
    try:
        with urllib.request.urlopen(r,timeout=30) as resp: return resp.status,resp.read().decode()
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
    except Exception as e: return -1,str(e)

print("== export ref probing ==")
for ref in ["nope","stm_nope","1","2026-01","2026-11","stmt_1","",None, 123, ["x"], {"$ne":None}]:
    d={"ref":ref} if ref is not None else {}
    s,b=req("POST","/api/partner/v1/export",ptok,d)
    print(repr(ref),s,b[:180])
    time.sleep(0.5)
print("== statement query valid-ish refs ==")
for ref in ["nope","stm_nope","1","2026-01","2026-11"]:
    s,b=req("GET",f"/api/partner/v1/statement?list_ref={ref}",ptok)
    print(ref,s,b[:180])
    time.sleep(0.5)
