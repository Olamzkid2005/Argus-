#!/usr/bin/env python3
"""Recon-safe HTTP probe helper. Tokens loaded from files, never printed.
Usage:
  probe.py GET <path> [tokenfile|none] [extra headers as k:v,...] [data]
"""
import sys, json, urllib.request, urllib.error
BASE = "https://55ff1f81eab49bd68d17.ctfbox.net"
def main():
    method, path = sys.argv[1], sys.argv[2]
    tokfile = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] != "none" else None
    extras = sys.argv[4] if len(sys.argv) > 4 else ""
    data = sys.argv[5].encode() if len(sys.argv) > 5 else None
    headers = {"Accept": "application/json", "User-Agent": "argus-probe/1.0"}
    if tokfile:
        headers["Authorization"] = "Bearer " + open(tokfile).read().strip()
    for kv in extras.split(","):
        if ":" in kv:
            k, v = kv.split(":", 1); headers[k] = v
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode()
            print("STATUS:", r.status)
            print("HEADERS:", json.dumps(dict(r.headers), indent=0)[:400])
            print("BODY:", body[:3000])
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        print("STATUS:", e.code)
        print("BODY:", body[:3000])
    except Exception as e:
        print("ERROR:", type(e).__name__, e)
if __name__ == "__main__":
    main()
