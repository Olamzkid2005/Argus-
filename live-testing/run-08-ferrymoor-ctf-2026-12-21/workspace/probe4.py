import json, urllib.request, urllib.error, time
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
def req(method,path,token=None,data=None):
    h={"Accept":"application/json","User-Agent":"argus/1.0"}
    if token: h["Authorization"]="Bearer "+token
    body=None
    if data is not None:
        body=json.dumps(data).encode(); h["Content-Type"]="application/json"
    r=urllib.request.Request(BASE+path,data=body,headers=h,method=method)
    try:
        with urllib.request.urlopen(r,timeout=30) as resp:
            return resp.status,resp.read().decode(),dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code,e.read().decode(),dict(e.headers)
    except Exception as e:
        return -1,str(e),{}

for p in ["/api/partner/v1/export","/api/partner/v1/commissions","/api/partner/v1/statement/x"]:
    s,b,h=req("OPTIONS",p,ptok)
    print("OPTIONS",p,s,"allow=",h.get("allow") or h.get("Allow"),b[:120])

print("== export ==")
for tok,lab in [(ptok,"ptok"),(None,"none")]:
    for body in [None,{},{"partner":"PA-3RYPFXUC"},{"partner":"PA-COCHVMFM"},{"format":"csv"},{"partner":"PA-3RYPFXUC","format":"csv"}]:
        s,b,h=req("POST","/api/partner/v1/export",tok,body)
        print(lab,"POST export",json.dumps(body) if body is not None else "None","->",s,b[:200])
        time.sleep(0.4)
