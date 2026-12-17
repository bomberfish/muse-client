#!/usr/bin/env python3
"""Local plain-HTTP mock of the login API for exercising muse-cli.
Usage: mock_auth.py PORT LOGFILE [password]. Logs method, path, auth and body.

With "password" the account needs a password: send_otp answers
contactPointRequiresPasswordLogin, confirm_password decrypts the
#PWD_BROWSER:5 envelope (fixture key, independent Python implementation)
and accepts the fixture password "fixture pass", then asks for a TOTP
two-factor code (123456). Pure Python, no extra packages."""
import base64, hashlib, json, struct, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

port, logf = int(sys.argv[1]), sys.argv[2]
PASSWORD_MODE = len(sys.argv) > 3 and sys.argv[3] == "password"
FIXTURE_PW = "fixture pass"
SK = bytes(range(0x40, 0x60))  # fixture server key, not a real one

# ---- sealed box open (XSalsa20-Poly1305), for the password mode ----
M32 = 0xffffffff
def _rotl(v, n): return ((v << n) | (v >> (32 - n))) & M32
def _salsa_core(x):
    x = list(x)
    def qr(a, b, c, d):
        x[b] ^= _rotl((x[a] + x[d]) & M32, 7); x[c] ^= _rotl((x[b] + x[a]) & M32, 9)
        x[d] ^= _rotl((x[c] + x[b]) & M32, 13); x[a] ^= _rotl((x[d] + x[c]) & M32, 18)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
        qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)
    return x
def _setup(k, inp):
    c = struct.unpack("<4I", b"expand 32-byte k"); kk = struct.unpack("<8I", k)
    i = struct.unpack("<4I", inp)
    return [c[0], *kk[:4], c[1], *i, c[2], *kk[4:], c[3]]
def _hsalsa(k, inp):
    x = _salsa_core(_setup(k, inp))
    return struct.pack("<8I", *[x[i] for i in (0, 5, 10, 15, 6, 7, 8, 9)])
def _xsalsa_stream(k, nonce, n):
    sub, out, ctr = _hsalsa(k, nonce[:16]), b"", 0
    while len(out) < n:
        j = _setup(sub, nonce[16:24] + struct.pack("<Q", ctr))
        x = _salsa_core(j)
        out += struct.pack("<16I", *[(a + b) & M32 for a, b in zip(x, j)]); ctr += 1
    return out[:n]
def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s, p, h = int.from_bytes(key[16:], "little"), (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        h = (h + int.from_bytes(msg[i:i+16] + b"\x01", "little")) * r % p
    return ((h + s) & ((1 << 128) - 1)).to_bytes(16, "little")
# X25519 (RFC 7748) and AES-256-GCM in plain Python: slow, test-only.
P25519 = 2**255 - 19
def x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little"); u = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, sw = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        b = (k >> t) & 1; sw ^= b
        if sw: x2, x3, z2, z3 = x3, x2, z3, z2
        sw = b
        A = x2 + z2; AA = A * A; B = x2 - z2; BB = B * B; E = AA - BB
        C = x3 + z3; D = x3 - z3; DA = D * A; CB = C * B
        x3 = (DA + CB) ** 2 % P25519; z3 = x1 * (DA - CB) ** 2 % P25519
        x2 = AA * BB % P25519; z2 = E * (AA + 121665 * E) % P25519
    if sw: x2, z2 = x3, z3
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")
def _xt(a): return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1
SBOX = [0] * 256
_p = _q = 1
while True:
    _p = _p ^ ((_p << 1) & 0xff) ^ (0x1b if _p & 0x80 else 0)
    _q ^= _q << 1; _q ^= _q << 2; _q ^= _q << 4; _q &= 0xff
    if _q & 0x80: _q ^= 0x09
    SBOX[_p] = _q ^ (((_q << 1) | (_q >> 7)) & 0xff) ^ (((_q << 2) | (_q >> 6)) & 0xff) \
        ^ (((_q << 3) | (_q >> 5)) & 0xff) ^ (((_q << 4) | (_q >> 4)) & 0xff) ^ 0x63
    if _p == 1: break
SBOX[0] = 0x63
def _expand(key):
    w = [list(key[i:i+4]) for i in range(0, 32, 4)]; rc = 1
    for i in range(8, 60):
        t = list(w[i-1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]; t[0] ^= rc; rc = _xt(rc)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i-8], t)])
    return [sum(w[4*r:4*r+4], []) for r in range(15)]
def _aes(rk, blk):
    s = [a ^ b for a, b in zip(blk, rk[0])]
    for r in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r < 14:
            m = []
            for c in range(4):
                a = s[4*c:4*c+4]; t = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[i] ^ t ^ _xt(a[i] ^ a[(i+1) % 4]) for i in range(4)]
            s = m
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)
def _gmul(x, y):
    z, R = 0, 0xe1 << 120
    for i in range(127, -1, -1):
        if (y >> i) & 1: z ^= x
        x = (x >> 1) ^ R if x & 1 else x >> 1
    return z
def aes_gcm_decrypt(key, iv, ct, tag, aad):
    rk = _expand(key); H = int.from_bytes(_aes(rk, bytes(16)), "big")
    def ghash(data):
        y = 0
        for i in range(0, len(data), 16):
            y = _gmul(y ^ int.from_bytes(data[i:i+16].ljust(16, b"\0"), "big"), H)
        return y
    pad = lambda b: b + bytes(-len(b) % 16)
    s = ghash(pad(aad) + pad(ct) + struct.pack(">QQ", 8 * len(aad), 8 * len(ct)))
    j0 = iv + b"\0\0\0\1"
    want = (s ^ int.from_bytes(_aes(rk, j0), "big")).to_bytes(16, "big")
    if want != tag: raise ValueError("bad gcm tag")
    out = b""
    for i in range(0, len(ct), 16):
        ctr = iv + struct.pack(">I", 2 + i // 16)
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], _aes(rk, ctr)))
    return out
NINE = b"\x09" + bytes(31)
def server_pk(): return base64.b64encode(x25519(SK, NINE)).decode()
def seal_open(c, sk):
    pk = x25519(sk, NINE)
    epk, tag, ct = c[:32], c[32:48], c[48:]
    k = _hsalsa(x25519(sk, epk), b"\0" * 16)
    nonce = hashlib.blake2b(epk + pk, digest_size=24).digest()
    ks = _xsalsa_stream(k, nonce, 32 + len(ct))
    if _poly1305(ks[:32], ct) != tag: raise ValueError("bad box")
    return bytes(a ^ b for a, b in zip(ct, ks[32:]))
def open_envelope(env):
    tag_, ver, ts, b64 = env.split(":", 3)
    assert tag_ == "#PWD_BROWSER" and ver == "5" and abs(int(ts) - time.time()) < 300
    b = base64.b64decode(b64)
    assert b[0] == 1 and b[1] == 7
    n = b[2] | (b[3] << 8)
    key = seal_open(b[4:4+n], SK)
    return aes_gcm_decrypt(key, bytes(12), b[4+n+16:], b[4+n:4+n+16], ts.encode()).decode()

SESSION = {"frl_access_token": "FRL-T", "refresh_token": "REF-T"}
VMS = {"vm_list": [{"vm_id": "0123abcd-0000-4000-8000-00000000beef",
                    "vm_ws_url": "wss://0123abcd-0000-4000-8000-00000000beef.metaaivm.com/ws",
                    "vm_auth_token": "GW-T", "default": True,
                    "vm_notary_tokens": {"/v1/noise": "NOT-T"},
                    "hatchling_vm_type": "standard"}]}
state = {"refreshed": False}

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def reply(self, st, obj, chunked=False):
        b = json.dumps(obj).encode()
        self.send_response(st)
        self.send_header("Content-Type", "application/json")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for i in range(0, len(b), 7):
                c = b[i:i+7]; self.wfile.write(b"%x\r\n%s\r\n" % (len(c), c))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def handle_any(self, m):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        with open(logf, "a") as f:
            f.write("%s %s auth=%s cookie=%s ua=%s body=%s\n" % (m, self.path,
                    self.headers.get("Authorization"), self.headers.get("Cookie"),
                    self.headers.get("User-Agent"), body))
        p = self.path
        if p == "/hatch/consent": return self.reply(200, {"needs_cookie_consent": True, "datr": "D-T"})
        if p == "/hatch/consent_record": return self.reply(200, {"success": True})
        if p == "/hatch/auth/start":
            return self.reply(200, {"access_token": "FLOW-T", "password_encryption":
                                    {"key_id": 7, "public_key": server_pk()} if PASSWORD_MODE else None})
        if p == "/hatch/auth/send_otp":
            if PASSWORD_MODE:
                return self.reply(400, {"type": "contactPointRequiresPasswordLogin",
                                        "detail": "Enter your password to continue.",
                                        "status": 400, "password_login_available": True,
                                        "auth_state": "PW-AS1"})
            return self.reply(200, {"auth_state": "AS", "flow": "login", "code_sent": True}, True)
        if p == "/hatch/auth/confirm_password":
            req = json.loads(body)
            try:
                ok = open_envelope(req["password"]) == FIXTURE_PW
            except Exception as e:
                with open(logf, "a") as f: f.write("envelope error: %r\n" % (e,))
                return self.reply(400, {"type": "encryptionUnavailable"})
            with open(logf, "a") as f: f.write("envelope ok, password %s\n" % ("matches" if ok else "wrong"))
            if not ok:
                return self.reply(400, {"type": "invalidPassword", "detail": "wrong", "auth_state": "PW-AS2"})
            return self.reply(200, {"two_factor_required": True, "two_factor_state": "TFS",
                                    "two_factor_methods": [{"method_id": "m1", "method_type": "TOTP",
                                                            "label": "Authenticator app"}]})
        if p == "/hatch/auth/two_factor":
            if json.loads(body).get("code") != "123456":
                return self.reply(400, {"type": "invalidCode"})
            return self.reply(200, SESSION)
        if p == "/hatch/auth/confirm_otp":
            if json.loads(body).get("otp_code") != "123456":
                return self.reply(400, {"type": "invalidCode", "detail": "bad code"})
            return self.reply(200, SESSION)
        if p == "/proton/login": return self.reply(200, {"access_token": "ABRA-T", "user_id": "1"})
        if p.startswith("/hatch/fetch_vms"):
            if self.headers.get("Authorization") == "Bearer ABRA-EXPIRED":
                return self.reply(401, {"type": "session_invalid"})
            return self.reply(200, VMS, True)
        if p == "/hatch/refresh_access_token": return self.reply(200, {"access_token": "ABRA-T2"})
        if p == "/hatch/logout": return self.reply(200, {})
        if p == "/proton/hatch/voice/tts/stream":
            if self.headers.get("Authorization") == "Bearer ABRA-EXPIRED":
                return self.reply(401, {"type": "session_invalid"})
            if self.headers.get("Accept") != "text/event-stream":
                return self.reply(406, {"type": "notAcceptable"})
            req = json.loads(body)
            # fake "MP3": ID3 tag + the text, in deltas of 5 bytes
            audio = b"ID3" + req.get("text", "").encode()
            ev = b""
            for i in range(0, len(audio), 5):
                d = {"type": "tts.delta", "audio": base64.b64encode(audio[i:i+5]).decode()}
                ev += b"data: " + json.dumps(d).encode() + b"\n\n"
            ev += b'data: {"type":"tts.done"}\n\n'
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for i in range(0, len(ev), 33):
                c = ev[i:i+33]; self.wfile.write(b"%x\r\n%s\r\n" % (len(c), c))
            self.wfile.write(b"0\r\n\r\n")
            return
        self.reply(404, {"type": "notFound"})
    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")

HTTPServer(("127.0.0.1", port), H).serve_forever()
