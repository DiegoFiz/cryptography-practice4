import secrets
from rsa import is_probable_prime

def safe_prime(bits):
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        p = 2 * q + 1
        if is_probable_prime(q) and is_probable_prime(p):
            return p

def dh_keypair(p, g):
    a = 2 + secrets.randbelow(p - 3)
    return a, pow(g, a, p)

def dh_shared(p, other_public, mine_private):
    if not 2 <= other_public <= p - 2:
        raise ValueError("public value out of range")
    return pow(other_public, mine_private, p)