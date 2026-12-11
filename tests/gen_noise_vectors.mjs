// Independent Noise_XX_25519_AESGCM_SHA256 (Node built-in crypto) used to
// produce cross-check vectors for tests/test_noise.c. Mirrors the structure
// of the Muse web client's NoiseXX. All keys are fixed test values.
//   node tests/gen_noise_vectors.mjs
import crypto from "node:crypto";

const sha = (b) => crypto.createHash("sha256").update(b).digest();
const hmac = (k, d) => crypto.createHmac("sha256", k).update(d).digest();
const cat = (...a) => Buffer.concat(a.map((x) => Buffer.from(x)));

const PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI = Buffer.from("302a300506032b656e032100", "hex");
const privKey = (raw) => crypto.createPrivateKey({ key: cat(PKCS8, raw), format: "der", type: "pkcs8" });
const pub = (raw) => crypto.createPublicKey(privKey(raw)).export({ format: "der", type: "spki" }).subarray(12);
const dh = (priv, p) =>
  crypto.diffieHellman({ privateKey: privKey(priv), publicKey: crypto.createPublicKey({ key: cat(SPKI, p), format: "der", type: "spki" }) });

function hkdf2(ck, ikm) {
  const t = hmac(ck, ikm), o1 = hmac(t, Buffer.from([1])), o2 = hmac(t, cat(o1, [2]));
  return [o1, o2];
}

class CS {
  constructor(k = null) { this.k = k; this.n = 0n; }
  iv() { const b = Buffer.alloc(12); b.writeBigUInt64BE(this.n++, 4); return b; }
  enc(ad, pt) {
    if (!this.k) return Buffer.from(pt);
    const c = crypto.createCipheriv("aes-256-gcm", this.k, this.iv()); c.setAAD(ad);
    return cat(c.update(pt), c.final(), c.getAuthTag());
  }
  dec(ad, ct) {
    if (!this.k) return Buffer.from(ct);
    const d = crypto.createDecipheriv("aes-256-gcm", this.k, this.iv()); d.setAAD(ad);
    d.setAuthTag(ct.subarray(ct.length - 16));
    return cat(d.update(ct.subarray(0, ct.length - 16)), d.final());
  }
}

class SS {
  constructor() {
    this.h = Buffer.alloc(32); Buffer.from("Noise_XX_25519_AESGCM_SHA256").copy(this.h);
    this.ck = Buffer.from(this.h); this.cs = new CS(); this.mh(Buffer.alloc(0));
  }
  mh(d) { this.h = sha(cat(this.h, d)); }
  mk(ikm) { const [ck, k] = hkdf2(this.ck, ikm); this.ck = ck; this.cs = new CS(k); }
  eh(pt) { const c = this.cs.enc(this.h, pt); this.mh(c); return c; }
  dh_(c) { const p = this.cs.dec(this.h, c); this.mh(c); return p; }
  split() { const [a, b] = hkdf2(this.ck, Buffer.alloc(0)); return [new CS(a), new CS(b)]; }
}

const range = (a, b) => Buffer.from(Array.from({ length: b - a }, (_, i) => a + i));
const ie = range(1, 33), is = range(101, 133), re = range(33, 65), rs = range(65, 97);
const p1 = Buffer.from([0x10, 0x01]), p2 = Buffer.from("attestation-blob"), p3 = Buffer.alloc(0);
const t1 = Buffer.from("hello from initiator"), t2 = Buffer.from("hello from responder");

const I = new SS(), R = new SS();
I.mh(pub(ie)); const m1 = cat(pub(ie), I.eh(p1));
R.mh(m1.subarray(0, 32)); R.dh_(m1.subarray(32));
R.mh(pub(re));
R.mk(dh(re, pub(ie))); const ers = R.eh(pub(rs));
R.mk(dh(rs, pub(ie))); const m2 = cat(pub(re), ers, R.eh(p2));
I.mh(m2.subarray(0, 32)); I.mk(dh(ie, m2.subarray(0, 32)));
const rsp = I.dh_(m2.subarray(32, 80)); I.mk(dh(ie, rsp));
if (!I.dh_(m2.subarray(80)).equals(p2)) throw new Error("p2");
const eis = I.eh(pub(is)); I.mk(dh(is, m2.subarray(0, 32))); const m3 = cat(eis, I.eh(p3));
const isp = R.dh_(m3.subarray(0, 48)); R.mk(dh(re, isp)); R.dh_(m3.subarray(48));
const hh = I.h;
const [isend] = I.split(); const [rrecv, rsend] = R.split();
const c1 = isend.enc(Buffer.alloc(0), t1);
if (!rrecv.dec(Buffer.alloc(0), c1).equals(t1)) throw new Error("t1");
const c2 = rsend.enc(Buffer.alloc(0), t2);

// The responder side (re, rs) is emitted so the C test can play the server.
for (const [n, v] of Object.entries({ V_IE: ie, V_IS: is, V_M1: m1, V_M2: m2, V_M3: m3, V_HH: hh, V_C1: c1, V_C2: c2 }))
  console.log(`static const char *${n} =\n    "${v.toString("hex")}";`);
