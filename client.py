import time
from cryptography.exceptions import InvalidTag
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for

def as_exchange(kdc, principal, password):
    k = string2key(password, salt_for(principal))
    preauth = enc(k, pack({'t': time.time()}))
    try:
        tgt, enc_part = kdc.as_req(principal, preauth)
        session_key = bytes.fromhex(unpack(dec(k, enc_part))['skey'])
    except InvalidTag:
        raise PermissionError("invalid credentials")
    return tgt, session_key

def make_authenticator(key, cname, t=None):
    if t is None:
        t = time.time()
    return enc(key, pack({'cname': cname, 't': t})), t

def tgs_exchange(kdc, tgt, session_key, cname, service):
    auth, _ = make_authenticator(session_key, cname)
    ticket, enc_part = kdc.tgs_req(tgt, auth, service)
    return ticket, bytes.fromhex(unpack(dec(session_key, enc_part))['skey'])

def verify_ap_rep(service_session_key, ap_rep, t_sent):
    try:
        return unpack(dec(service_session_key, ap_rep))['t'] == t_sent
    except Exception:
        return False