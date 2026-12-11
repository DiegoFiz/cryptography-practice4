import hashlib
from basics import xor_bytes
from rsa import generate_keypair, sign, verify
from dh import safe_prime, dh_keypair, dh_shared

def kdf(s):
    return hashlib.sha256(str(s).encode()).digest()

def H(x, n):
    return int.from_bytes(hashlib.sha256(str(x).encode()).digest(), 'big') % n

def run(signed, p, g, msg=b"transfer 100 EUR to Carol"):
    log = []
    pub_b, priv_b = generate_keypair(1024)
    a, A = dh_keypair(p, g)
    b, B = dh_keypair(p, g)
    m1, M1 = dh_keypair(p, g)          # Mallory towards Bob
    m2, M2 = dh_keypair(p, g)          # Mallory towards Alice
    log.append(f"Alice -> Bob: A = {hex(A)[:14]}...")
    log.append(f"Mallory -> Bob: M1 = {hex(M1)[:14]}... (replaces A)")
    k_bm = kdf(dh_shared(p, M1, b))
    sig = sign(priv_b, H(B, pub_b[0]))
    log.append(f"Bob -> Alice: B = {hex(B)[:14]}..." + (f", sig = {hex(sig)[:14]}..." if signed else ""))
    log.append(f"Mallory -> Alice: M2 = {hex(M2)[:14]}... (replaces B)")
    if signed:
        bad = not verify(pub_b, H(M2, pub_b[0]), sig)
        log.append("Alice checks the signature: " + ("INVALID, aborts" if bad else "valid"))
        if bad:
            return log, True
    ct = xor_bytes(msg, kdf(dh_shared(p, M2, a)))
    log.append(f"Alice -> Bob: {ct.hex()}")
    seen = xor_bytes(ct, kdf(dh_shared(p, A, m2)))
    log.append(f"Mallory reads: {seen!r}")
    ct2 = xor_bytes(seen, kdf(dh_shared(p, B, m1)))
    log.append(f"Mallory -> Bob: {ct2.hex()}")
    log.append(f"Bob reads: {xor_bytes(ct2, k_bm)!r}")
    return log, False

if __name__ == "__main__":
    p, g = safe_prime(256), 2
    print("== Sin firma ==")
    print(*run(False, p, g)[0], sep="\n")
    print("== Con firma RSA ==")
    log, det = run(True, p, g)
    print(*log, sep="\n")
    print("Sustitucion detectada:", det)