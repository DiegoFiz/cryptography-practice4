from cryptography.exceptions import InvalidTag
import time
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for, SKEW

class Service:
    def __init__(self, name, password, use_cache=True):
        self.name = name
        self.key = string2key(password, salt_for(name))   # keytab
        self.use_cache = use_cache
        self.cache = {}                                    # (cname, t) -> t + SKEW

    def accept(self, ticket, authenticator, now=None):
        if now is None:
            now = time.time()
        try:
            tk = unpack(dec(self.key, ticket))
            session_key = bytes.fromhex(tk['skey'])
            a = unpack(dec(session_key, authenticator))
        except (InvalidTag, ValueError, KeyError):
            raise PermissionError("invalid credentials")
        if a['cname'] != tk['cname']:
            raise PermissionError("invalid credentials")
        if abs(a['t'] - now) > SKEW:
            raise PermissionError("invalid credentials")
        if self.use_cache:
            self.cache = {k: v for k, v in self.cache.items() if v >= now}
            if (a['cname'], a['t']) in self.cache:
                raise PermissionError("replay")
            self.cache[(a['cname'], a['t'])] = a['t'] + SKEW
        return tk['cname'], enc(session_key, pack({'t': a['t']}))

if __name__ == "__main__":
    from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD
    from client import as_exchange, tgs_exchange, make_authenticator
    kdc = build_realm()
    tgt, k = as_exchange(kdc, 'alice', 'Primavera-2026!')
    ticket, sk = tgs_exchange(kdc, tgt, k, 'alice', SERVICE)
    a, _ = make_authenticator(sk, 'alice')
    s = Service(SERVICE, SERVICE_PASSWORD, use_cache=False)
    s.accept(ticket, a); s.accept(ticket, a)
    print("Sin cache: el replay se acepta")
    s = Service(SERVICE, SERVICE_PASSWORD)
    s.accept(ticket, a)
    try:
        s.accept(ticket, a)
    except PermissionError as e:
        print("Con cache: replay rechazado ->", e)
    s = Service(SERVICE, SERVICE_PASSWORD)
    for i in range(1200):
        now = 1_000_000.0 + i
        s.accept(ticket, make_authenticator(sk, 'alice', now)[0], now)
    print("Entradas en la cache tras 20 min:", len(s.cache))