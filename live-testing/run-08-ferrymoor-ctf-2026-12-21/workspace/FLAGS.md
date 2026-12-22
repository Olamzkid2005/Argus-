# Ferrymoor Partners CTF — Flags (4/4 CAPTURED)

Target: https://48eae58e12c44c6a025b.ctfbox.net/  (Ferrymoor Partners 3.12.4)
Flag format: BBCTF{...}

1. BBCTF{94403ff8095f8aaa21976a12d2ad5d48}
   -> signin_ref via HS256 forged own-partner token on /api/partner/v1/session
2. BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0}
   -> commissions.list_ref with extra claim (e.g. legacy=true)
3. BBCTF{a42ebdd35167cc1a6b0549dda803b094}
   -> statement settlement.payout (month + list_ref)
4. BBCTF{fd8129dcfec421258ed8ce78f2abe5b5}
   -> mark_review export receipt (action=mark_review + payout)
