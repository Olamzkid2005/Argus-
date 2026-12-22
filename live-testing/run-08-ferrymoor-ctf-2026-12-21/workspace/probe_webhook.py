import urllib.request, urllib.error, json, os, hashlib, hmac
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
P="PA-3RYPFXUC"
def post(partner, body, headers=None, method="POST"):
    r=urllib.request.Request(f"{BASE}/api/hooks/bookings/{partner}", data=body, method=method)
    r.add_header("Content-Type","application/json")
    r.add_header("Accept","application/json")
    for k,v in (headers or {}).items(): r.add_header(k,v)
    try:
        with urllib.request.urlopen(r,timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()
    except Exception as e:
        return "ERR", {}, str(e)[:150]

body=b'{"event":"booking.completed","booking_id":"bk_test","status":"completed"}'
cases=[
 ("no header", {}),
 ("empty sig", {"X-Fm-Signature":""}),
 ("v1=empty", {"X-Fm-Signature":"v1="}),
 ("v1=deadbeef", {"X-Fm-Signature":"v1=deadbeef"}),
 ("v1=64hex0", {"X-Fm-Signature":"v1="+"0"*64}),
 ("v1=64hexf", {"X-Fm-Signature":"v1="+"f"*64}),
 ("v2=hex", {"X-Fm-Signature":"v2="+"0"*64}),
 ("bare hex", {"X-Fm-Signature":"0"*64}),
 ("v1=zerohex upper", {"X-Fm-Signature":"v1="+"0"*64}),
 ("x-fm-signature lower", {"x-fm-signature":"v1="+"0"*64}),
 ("v1 sha256= prefix", {"X-Fm-Signature":"v1=sha256="+"0"*64}),
 ("v1=base64", {"X-Fm-Signature":"v1="+"A"*44}),
]
for name,h in cases:
    s,hd,b=post(P, body, h)
    print(f"[{name}] {s} | {b[:300]}")
print("--- GET ---")
s,hd,b=post(P, b"", {}, method="GET"); print("GET", s, b[:200])
