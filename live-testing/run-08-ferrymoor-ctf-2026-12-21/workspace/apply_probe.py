import urllib.request, urllib.error, json, os
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
sess=open("/tmp/argus_ctf_ferrymoor/session_token.txt").read().strip()
def post(path, body):
    r=urllib.request.Request(BASE+path, data=json.dumps(body).encode(),
        headers={"Authorization":"Bearer "+sess,"Content-Type":"application/json","Accept":"application/json"}, method="POST")
    try:
        with urllib.request.urlopen(r,timeout=15) as resp: return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
for body in [{"agency":"Probe Agency A","city":"Truro"}, {"agency":"Probe Agency A","city":"Truro"}]:
    s,b=post("/api/v1/partners/apply", body)
    print(s, b[:600])
