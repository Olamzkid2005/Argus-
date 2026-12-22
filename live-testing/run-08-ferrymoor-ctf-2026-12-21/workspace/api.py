import urllib.request, urllib.error, json, os, sys, time
WS="/tmp/argus_ctf_ferrymoor"; BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
sys.path.insert(0, WS)
from mint import mint
_count=[0]; _tok=[None]
def token(sub="PA-3RYPFXUC"):
    if _tok[0] is None or _count[0]>=22:
        _tok[0]=mint(sub); _count[0]=0
    _count[0]+=1
    return _tok[0]
def call(method, path, body=None, sub="PA-3RYPFXUC", headers=None, tok=None):
    t = tok or token(sub)
    h={"Authorization":"Bearer "+t,"Accept":"application/json"}
    if headers: h.update(headers)
    data=None
    if body is not None:
        data=body if isinstance(body,(bytes,bytearray)) else json.dumps(body).encode()
        h.setdefault("Content-Type","application/json")
    r=urllib.request.Request(BASE+path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return "ERR", str(e)[:150]
