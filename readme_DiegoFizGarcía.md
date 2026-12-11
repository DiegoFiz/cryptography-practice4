# Practice 4 (Cryptography): RSA, Diffie–Hellman and Kerberos

Student: Diego Fiz García.

GitHub link: 

## 1. How to run the project

This practice has been done in Python 3.14.7. Parts A and B only use the standard library, but Part C needs the `cryptography` package. `p4_kdc.py` must be in the same folder. I didn't touch it and it isn't in the zip.

- `basics.py`: `egcd`, `modinv` and `xor_bytes`, taken from my Practice 1.
- `rsa.py` (A1-A3), `dh.py` (B1), `mitm.py` (B2), `client.py` (C1) and `service.py` (C2, C3).
- `tests/test_all.py`: all the tests.

Commands, from the project folder:

pip install cryptography pytest
python mitm.py
python service.py
python -m pytest -q tests

`mitm.py` prints the transcript for B2, and `service.py` runs the C3 demo. The tests take around 7 seconds and they all pass. They check every value given in the statement, every row of the C2 table, the primes below 10,000, five Carmichael numbers, the range checks, the 2048-bit round trip, the A3 forgery, B1, B2, the login, the replay and the cleaning of the cache. All random numbers come from `secrets`, and all inverses from my own `modinv` (never `pow(e, -1, m)`).

## 2. A1: primality and key generation

`is_probable_prime` first divides by small primes and then runs Miller–Rabin with 40 rounds, so the error is below 2^-80. The check values come out right: 561 and 2^67 - 1 are composite, and 2^89 - 1 and 2^127 - 1 are prime. In `generate_keypair` I also reject p = q and the cases where gcd(e, phi) is not 1, and d is computed with my `modinv`.

I measured `generate_keypair` five times for each size:

| Bits | Mean time | Range |
|---|---|---|
| 1024 | 0.09 s | 0.06 - 0.15 s |
| 2048 | 1.62 s | 0.63 - 3.14 s |

The times jump around because nobody knows how many random candidates fail before a prime shows up. About 1024 bits: it gives only around 80 bits of security, so it is not enough nowadays.

## 3. A2: encrypt and decrypt

With the toy key (p = 61, q = 53) I get n = 3233 and phi(n) = 3120. Then `modinv(17, 3120)` is 2753, `encrypt((3233, 17), 65)` is 2790 and `decrypt((3233, 2753), 2790)` gives 65 back. `encrypt` raises `ValueError` when m is not in 0 <= m < n. I also checked 50 random messages with a new 2048-bit key, and all of them decrypt correctly.

Textbook RSA is deterministic, so a given message always produces the same ciphertext. This is a problem if the message is "yes" or "no": the attacker just encrypts both words with the public key and sees which one matches. He never has to break RSA. Random padding like OAEP solves it.

## 4. A3: the forgery

With the toy key, `sign` gives 1027 for the message 2 and 1857 for the message 3. `forge_product` multiplies the two messages and the two signatures modulo n, which gives m = 6 and s = 1027 * 1857 mod 3233 = **2902**. That is exactly what `sign` returns with the private key, and `verify` accepts it.

The reason is that s = m^d mod n is multiplicative, so (m1^d)(m2^d) = (m1 m2)^d mod n. With PSS the signature is not on m itself but on an encoding of m made with a hash and a random salt. If you multiply two such signatures, the result doesn't have the structure of a valid encoding and the verifier rejects it.

## 5. B1: the exchange

With p = 23, g = 5 and private values 6 (Alice) and 15 (Bob), Alice publishes 8, Bob publishes 19 and both get the secret 2.

`dh_shared` raises `ValueError` if the public value is outside 2 ... p-2. If it accepted 1, the secret would always be 1. With p-1 it would be either 1 or p-1, depending on whether the exponent is even or odd. Either way the attacker knows the key without solving any discrete logarithm.

Generating a 256-bit safe prime with `safe_prime(256)` took 0.81 s on average over 5 runs (between 0.15 and 1.6 s). With g = 2 both parties get the same secret. 256 bits is far too small, because there are sub-exponential algorithms for the discrete logarithm, so a real prime needs at least 2048 bits.

## 6. B2: Mallory in the middle

Alice, Bob and Mallory are three objects in the same process. Mallory sends M1 to Bob and M2 to Alice instead of the real values, so each of them ends up with a key shared with her. The keys are `sha256(secret).digest()` and the message is encrypted with `xor_bytes`. This is the transcript without the signature (values shortened, they change in every run):

Alice -> Bob: A = 0x4c67237d528c1d...
Mallory -> Bob: M1 = 0x449e2832105351... (replaces A)
Bob -> Alice: B = 0x50aedcbd6b3055...
Mallory -> Alice: M2 = 0x399cb61cf264b3... (replaces B)
Alice -> Bob: 19d63b01b53d3e6668be8fff3b403d9569f6816bc95213f2fa
Mallory reads: b'transfer 100 EUR to Carol'
Mallory -> Bob: 1f17346482c48d53910cba168c2997a4593dd86bbf09eadea4
Bob reads: b'transfer 100 EUR to Carol'

Bob reads the message and has no idea that someone was in the middle. For the fixed version, Bob gets an RSA key pair from Part A and sends B together with `sign(priv_bob, H(B))`, where H is SHA-256 reduced mod n. Alice checks the signature with Bob's public key. Since Mallory sent her M2, the check fails and Alice stops ("INVALID, aborts"). Mallory can't sign H(M2) without Bob's private key.

"Alice knows Bob's public key in advance" means she got it through a channel that Mallory can't change. For example, a certificate signed by a CA that she already trusts, or a fingerprint that they compared in person. If Mallory could swap that key, she would sign with her own and the attack would work again. In Part C we get the same guarantee with symmetric keys shared with the KDC, so no public key is needed.

## 7. C1: the client

`as_exchange` derives the key with `string2key` and `salt_for`, sends the pre-authentication, and returns the TGT and the session key. `tgs_exchange` sends an authenticator built with `make_authenticator` and returns the service ticket and the service session key. `verify_ap_rep` only returns True if the AP-REP decrypts with the service session key and contains the same timestamp that the client sent. Alice can log in with `Primavera-2026!`, and with any other password it raises `PermissionError`.

The wrong password is detected by the **KDC**, inside `as_req`. The client encrypts the pre-authentication with a key derived from the wrong password, so the KDC can't decrypt it with Alice's real key and AES-GCM raises `InvalidTag`. The KDC never sees the password itself.

## 8. C2: the service

`Service` derives its own key from `SERVICE_PASSWORD` (this is its keytab). It never calls the KDC and never reads `kdc.keys`. In `accept` it decrypts the ticket and then the authenticator, compares the names, checks the timestamp against `SKEW` on both sides, and returns the name plus an AP-REP with the same timestamp. Any failure raises `PermissionError`.

| Case | Result |
|---|---|
| Alice's ticket, fresh authenticator | Accepted as `alice`, `verify_ap_rep` True |
| Authenticator naming `bob` | Rejected |
| Authenticator 301 s in the future | Rejected |
| Authenticator 120 s in the future | Accepted |
| Authenticator made with a random key | Rejected |

The service doesn't need the KDC because the ticket is encrypted with a key that only the KDC and the service know. If it decrypts, the KDC created it. If the service asked the KDC for every request, the KDC would become a bottleneck and a single point of failure: when it is down nobody can log in, and every request is slower.

## 9. C3: the replay cache

With no cache, the same ticket and authenticator are accepted twice, so someone who captures them can send them again. `service.py` shows this. The cache stores `(cname, t)` with the value `t + SKEW` and deletes the expired entries before each check. If the same pair is sent twice, the first is accepted and the second rejected. A fresh authenticator with the same ticket is accepted. After `2 * SKEW` the old entries are gone.

In the simulation I did one authentication per second for 20 minutes, passing the time through `now`. At the end the cache holds **301 entries** (`SKEW + 1`).

An entry has to stay until `t + SKEW`, because an authenticator is accepted while |t - now| <= SKEW. This is not always `SKEW` seconds from when it arrives: one dated 120 s in the future can still be accepted until now + 120 + SKEW, which is up to `2 * SKEW` after arriving. In my simulation t = now, so it is exactly `SKEW`.

If there are two copies of the service behind a load balancer and each has its own cache, the attacker sends the captured pair to the copy that hasn't seen it, and it gets accepted. The cache must be shared between the copies, or each client must always go to the same one.

## 10. Part B and Part C: what each one trusts

In Part B, Alice has to know Bob's public key beforehand. If an attacker replaces it with his own, he can do the man-in-the-middle attack with signatures that look valid. In Part C the service has never heard of Alice and there is no public key. What is trusted in advance are symmetric secrets: every user shares one with the KDC, and the service does too. If the attacker steals the KDC's key database (or the `krbtgt` key), he can forge tickets for any user and any service in the realm. If he only gets one service key, he can forge tickets for that service alone.

## 11. What does not work or has limits

- The timings depend on the computer and on luck (Section 2).
- The replay cache lives in memory and isn't shared, so it doesn't work with several copies of the service (Section 9).
- For speed, the MITM demo uses a 256-bit prime and a 1024-bit RSA key. Those sizes are not secure.
- I only tested everything on one machine.

## 12. Use of artificial intelligence tools

As the statement allows, I used Claude (Anthropic) only as a programming assistant in this practice, specifically to correct coding errors made while programming, to help me download some libraries that I hadn't yet downloaded, and to verify that the results obtained when running the ".py" files are correct.