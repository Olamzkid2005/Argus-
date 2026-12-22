import json, urllib.request, urllib.error, time, concurrent.futures
BASE="https://55ff1f81eab49bd68d17.ctfbox.net"
ptok=open("/tmp/argus_ctf_ferrymoor/partner_token_fresh.txt").read().strip()
words=[w.strip() for w in open("/tmp/argus_ctf_ferrymoor/words.txt") if w.strip()]
# add some more
words += ["commissions/PA-3RYPFXUC","commissions?partner=x","statement/PA-3RYPFXUC","settlement/PA-3RYPFXUC","payout","statements/PA-3RYPFXUC","by-partner","by-partner/PA-3RYPFXUC","partner-commissions","partner-statements"]
def req(path):
    h={"Accept":"application/json","User-Agent":"argus/1.0","Authorization":"Bearer "+ptok}
    r=urllib.request.Request(BASE+path,headers=h,method="GET")
    try:
        with urllib.request.urlopen(r,timeout=15) as resp: return path,resp.status,len(resp.read())
    except urllib.error.HTTPError as e: return path,e.code,len(e.read())
    except Exception as e: return path,-1,0
paths=[]
for pre in ["/api/partner/v1/","/api/partner/v2/"]:
    for w in words: paths.append(pre+w)
hits=[]
with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
    for path,st,ln in ex.map(req,paths):
        if st not in (404,):
            hits.append((st,path,ln))
for st,p,ln in sorted(hits):
    print(st,p,ln)
