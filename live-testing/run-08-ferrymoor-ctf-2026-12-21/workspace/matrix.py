import json, urllib.request, urllib.error, time, base64, os
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
D="/tmp/argus_ctf_ferrymoor"
def tok(name):
    return open(os.path.join(D,name)).read().strip()
def req(method, path, token=None, data=None, headers=None):
    h={"Accept":"application/json","User-Agent":"argus/1.0"}
    if token: h["Authorization"]="Bearer "+token
    if headers: h.update(headers)
    body=None
    if data is not None:
        body=json.dumps(data).encode(); h["Content-Type"]="application/json"
    r=urllib.request.Request(BASE+path, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return -1, str(e)

sess=tok("session_token.txt")
ptok=tok("partner_token.txt")
ptokf=tok("partner_token_fresh.txt")
print("sess len",len(sess),"ptok len",len(ptok),"ptokf len",len(ptokf))
# decode JWT payload for exp
def jwt_payload(t):
    try:
        p=t.split(".")[1]; p+="="*(-len(p)%4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception as e:
        return {"err":str(e)}
print("ptok payload",jwt_payload(ptok))
print("ptokf payload",jwt_payload(ptokf))
print("now",int(time.time()))

endpoints=[
 ("GET","/api/partner/v1/commissions?partner=PA-COCHVMFM"),
 ("GET","/api/partner/v1/commissions?partner=PA-3RYPFXUC"),
 ("GET","/api/partner/v2/profile"),
 ("GET","/api/partner/v2/quotes"),
 ("GET","/api/partner/v2/bookings"),
 ("GET","/api/partner/v2/messages"),
 ("GET","/api/v1/me"),
 ("GET","/api/partner/v1/session"),
]
for label,t in [("none",None),("sess",sess),("ptok",ptok),("ptokf",ptokf)]:
    print("==== TOKEN",label,"====")
    for m,p in endpoints:
        s,b=req(m,p,t)
        print(f"{m} {p} -> {s} {b[:160]}")
