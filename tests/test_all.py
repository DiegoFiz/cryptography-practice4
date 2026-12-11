import sys, os, time, secrets
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import pytest
from basics import modinv
from rsa import *
from dh import *
import mitm
from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD, SKEW
from client import *
from service import Service

PUB, PRIV = (3233, 17), (3233, 2753)
PRIMES = [n for n in range(2, 10000) if all(n % d for d in range(2, int(n**.5) + 1))]

def test_miller_rabin():
    assert not is_probable_prime(561)
    assert not is_probable_prime(2**67 - 1)
    assert is_probable_prime(2**89 - 1) and is_probable_prime(2**127 - 1)

def test_primes_below_10000():
    assert [n for n in range(10000) if is_probable_prime(n)] == PRIMES

@pytest.mark.parametrize("c", [561, 1105, 1729, 2465, 6601])
def test_carmichael(c):
    assert not is_probable_prime(c)

def test_toy_rsa():
    assert modinv(17, 3120) == 2753
    assert encrypt(PUB, 65) == 2790
    assert decrypt(PRIV, 2790) == 65

def test_encrypt_range():
    with pytest.raises(ValueError):
        encrypt(PUB, 3233)

def test_2048():
    pub, priv = generate_keypair(2048)
    for _ in range(50):
        m = secrets.randbelow(pub[0])
        assert decrypt(priv, encrypt(pub, m)) == m

def test_forgery():
    s1, s2 = sign(PRIV, 2), sign(PRIV, 3)
    assert (s1, s2) == (1027, 1857)
    m, s = forge_product(PUB, 2, s1, 3, s2)
    assert (m, s) == (6, 2902) and verify(PUB, m, s)

def test_dh_toy():
    A, B = pow(5, 6, 23), pow(5, 15, 23)
    assert (A, B) == (8, 19)
    assert dh_shared(23, B, 6) == dh_shared(23, A, 15) == 2

@pytest.mark.parametrize("v", [0, 1, 22, 23])
def test_dh_range(v):
    with pytest.raises(ValueError):
        dh_shared(23, v, 6)

def test_dh_safe_prime():
    p = safe_prime(256)
    a, A = dh_keypair(p, 2)
    b, B = dh_keypair(p, 2)
    assert dh_shared(p, B, a) == dh_shared(p, A, b)

def test_mitm():
    p = safe_prime(256)
    assert mitm.run(False, p, 2)[1] is False
    assert mitm.run(True, p, 2)[1] is True

@pytest.fixture(scope="module")
def w():
    kdc = build_realm()
    tgt, k = as_exchange(kdc, 'alice', 'Primavera-2026!')
    ticket, sk = tgs_exchange(kdc, tgt, k, 'alice', SERVICE)
    return kdc, ticket, sk

def test_login(w):
    with pytest.raises(PermissionError):
        as_exchange(w[0], 'alice', 'mala')

def test_c2(w):
    _, ticket, sk = w
    now = time.time()
    s = Service(SERVICE, SERVICE_PASSWORD)
    a, t = make_authenticator(sk, 'alice', now)
    name, rep = s.accept(ticket, a, now)
    assert name == 'alice' and verify_ap_rep(sk, rep, t)
    for cname, dt, key in [('bob', 1, sk), ('alice', 301, sk), ('alice', 2, secrets.token_bytes(16))]:
        with pytest.raises(PermissionError):
            s.accept(ticket, make_authenticator(key, cname, now + dt)[0], now)
    assert s.accept(ticket, make_authenticator(sk, 'alice', now + 120)[0], now)[0] == 'alice'

def test_replay(w):
    _, ticket, sk = w
    now = time.time()
    a, _ = make_authenticator(sk, 'alice', now)
    s0 = Service(SERVICE, SERVICE_PASSWORD, use_cache=False)
    s0.accept(ticket, a, now); s0.accept(ticket, a, now)
    s = Service(SERVICE, SERVICE_PASSWORD)
    s.accept(ticket, a, now)
    with pytest.raises(PermissionError):
        s.accept(ticket, a, now)
    s.accept(ticket, make_authenticator(sk, 'alice', now + 1)[0], now + 1)
    s.accept(ticket, make_authenticator(sk, 'alice', now + 2 * SKEW)[0], now + 2 * SKEW)
    assert len(s.cache) == 1

def test_cache_size(w):
    _, ticket, sk = w
    s = Service(SERVICE, SERVICE_PASSWORD)
    for i in range(1200):
        now = 1_000_000.0 + i
        s.accept(ticket, make_authenticator(sk, 'alice', now)[0], now)
    assert len(s.cache) == SKEW + 1