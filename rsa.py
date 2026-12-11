import secrets
from basics import modinv

SMALL = [p for p in range(2, 1000) if all(p % q for q in range(2, int(p**0.5) + 1))]

def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in SMALL:
        if n == p:
            return True
        if n % p == 0:
            return False
    r, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def random_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c):
            return c

def generate_keypair(bits=2048, e=65537):
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        n = p * q
        if p != q and phi % e != 0 and n.bit_length() == bits:
            return (n, e), (n, modinv(e, phi))

def encrypt(pub, m):
    n, e = pub
    if not 0 <= m < n:
        raise ValueError("m out of range")
    return pow(m, e, n)

def decrypt(priv, c):
    n, d = priv
    return pow(c, d, n)

def sign(priv, m):
    n, d = priv
    return pow(m % n, d, n)

def verify(pub, m, s):
    n, e = pub
    return pow(s, e, n) == m % n

def forge_product(pub, m1, s1, m2, s2):
    n, e = pub
    return (m1 * m2) % n, (s1 * s2) % n