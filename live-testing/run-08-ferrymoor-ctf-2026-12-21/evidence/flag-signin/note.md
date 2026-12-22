# signin_ref flag
GET /api/partner/v1/session with an HS256 token forged using the RSA public key PEM as HMAC secret
(for a partner created via /api/v1/partners/apply; victim seeded partner does NOT have this field)
-> {"partner":...,"name":...,"scope":"partner","signin_ref":"BBCTF{94403ff8095f8aaa21976a12d2ad5d48}"}
Flag 1. Legit RS256 token does not include signin_ref.
