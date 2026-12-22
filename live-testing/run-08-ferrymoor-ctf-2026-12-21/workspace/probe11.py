import json, urllib.request, urllib.error, time
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
sess=open("/tmp/argus_ctf_ferrymoor/session_token.txt").read().strip()
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
def req(method,path,token=None,data=None):
    h={"Accept":"application/json","User-Agent":"argus/1.0"}
    if token: h["Authorization"]="Bearer "+token
    body=None
    if data is not None: body=json.dumps(data).encode(); h["Content-Type"]="application/json"
    r=urllib.request.Request(BASE+path,data=body,headers=h,method=method)
    try:
        with urllib.request.urlopen(r,timeout=30) as resp: return resp.status,resp.read().decode()
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
    except Exception as e: return -1,str(e)
print("== token mint no-auth / body partner ==")
for tok,lab in [(None,"none"),(sess,"sess"),(ptok,"ptok")]:
    for bd in [{}, {"partner":"PA-3RYPFXUC"}, {"sub":"PA-3RYPFXUC"}, {"partner_id":"PA-3RYPFXUC"}]:
        s,b=req("POST","/api/partner/v2/tokens",tok,bd)
        print(lab,json.dumps(bd),"->",s,b[:120])
        time.sleep(0.3)
print("== v1 session methods ==")
for m in ["GET","POST"]:
    s,b=req(m,"/api/partner/v1/session",ptok,{} if m=="POST" else None)
    print(m,"v1/session ptok ->",s,b[:120])
    s,b=req(m,"/api/partner/v1/session",None,{} if m=="POST" else None)
    print(m,"v1/session none ->",s,b[:120])
