import json, base64, hashlib
D="/tmp/argus_ctf_ferrymoor"
tok=open(D+"/partner_token_fresh.txt").read().strip()
pem=open(D+"/pub.pem").read()
def b64d(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
h,p,s=tok.split(".")
print("header",json.loads(b64d(h)))
sig=b64d(s); print("sig len",len(sig))
try:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key=load_pem_public_key(pem.encode())
    si=(h+"."+p).encode()
    try:
        key.verify(sig,si,padding.PKCS1v15(),hashes.SHA256())
        print("RS256 verify against published key: OK")
    except Exception as e:
        print("RS256 verify FAILED:",e)
except Exception as e:
    print("cryptography unavailable:",e)
