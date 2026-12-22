import sys; sys.path.insert(0,"/tmp/argus_ctf_ferrymoor")
from api import call
tests=[
  ("no body", None),
  ("empty obj", {}),
  ("only format", {"format":"csv"}),
  ("only ref", {"ref":"x"}),
  ("format+empty ref", {"format":"csv","ref":""}),
  ("format+ref x", {"format":"csv","ref":"x"}),
  ("format+month", {"format":"csv","ref":"2025-09"}),
  ("format+partner", {"format":"csv","ref":"PA-3RYPFXUC"}),
  ("bad format", {"format":"xml","ref":"x"}),
  ("format pdf ref x", {"format":"pdf","ref":"x"}),
]
for name,b in tests:
    s,r=call("POST","/api/partner/v1/export",b)
    print(f"[{name}] {s} | {r[:400]}")
