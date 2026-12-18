/* ML-KEM (FIPS 203) in plain JavaScript: a line-by-line port of the mlkem-lab
   Python implementation (src/core), for the in-browser showcase.
   EDUCATIONAL: not constant-time, not for real keys.
   Works in browsers (window.MLKEM) and Node (module.exports). */
(function (root) {
  "use strict";
  const Q = 3329, N = 256;

  /* ---- Keccak-f[1600], SHA3 and SHAKE (FIPS 202), 64-bit lanes as BigInt ---- */
  const RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n,
    0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn,
    0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n,
    0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n,
    0x80000001n, 0x8000000080008008n];
  const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  const M64 = (1n << 64n) - 1n;
  const rotl = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  function keccakF(A) {
    const C = new Array(5), B = new Array(25);
    for (let r = 0; r < 24; r++) {
      for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
      for (let x = 0; x < 5; x++) {
        const D = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1);
        for (let y = 0; y < 25; y += 5) A[y + x] ^= D;
      }
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y], ROT[x + 5 * y]);
      for (let y = 0; y < 25; y += 5) for (let x = 0; x < 5; x++)
        A[y + x] = B[y + x] ^ ((~B[y + (x + 1) % 5] & M64) & B[y + (x + 2) % 5]);
      A[0] ^= RC[r];
    }
  }
  /* Sponge with incremental squeeze: rate in bytes, domain-separation suffix. */
  function sponge(rate, suffix, data) {
    const A = new Array(25).fill(0n);
    const absorbBlock = (blk) => {
      for (let i = 0; i < rate / 8; i++) {
        let v = 0n;
        for (let b = 7; b >= 0; b--) v = (v << 8n) | BigInt(blk[8 * i + b]);
        A[i] ^= v;
      }
      keccakF(A);
    };
    let off = 0;
    for (; off + rate <= data.length; off += rate) absorbBlock(data.subarray(off, off + rate));
    const last = new Uint8Array(rate);
    last.set(data.subarray(off));
    last[data.length - off] ^= suffix;
    last[rate - 1] ^= 0x80;
    absorbBlock(last);
    let buf = new Uint8Array(0), pos = 0, first = true;
    return function squeeze(n) {
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        if (pos === buf.length) {
          if (!first) keccakF(A);
          first = false;
          buf = new Uint8Array(rate);
          for (let j = 0; j < rate / 8; j++) {
            let v = A[j];
            for (let b = 0; b < 8; b++) { buf[8 * j + b] = Number(v & 0xffn); v >>= 8n; }
          }
          pos = 0;
        }
        out[i] = buf[pos++];
      }
      return out;
    };
  }
  const sha3_256 = d => sponge(136, 0x06, d)(32);
  const sha3_512 = d => sponge(72, 0x06, d)(64);
  const shake128 = d => sponge(168, 0x1f, d);
  const shake256 = (d, n) => sponge(136, 0x1f, d)(n);

  /* ---- helpers ---- */
  const cat = (...a) => { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
  const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const unhex = s => new Uint8Array((s.match(/../g) || []).map(h => parseInt(h, 16)));
  const mod = x => ((x % Q) + Q) % Q;
  const centered = x => { x = mod(x); return x > Q >> 1 ? x - Q : x; };

  /* ---- hashing functions of FIPS 203 §4.1 ---- */
  const H = s => sha3_256(s);
  const J = s => shake256(s, 32);
  const G = c => { const o = sha3_512(c); return [o.subarray(0, 32), o.subarray(32)]; };
  const PRF = (eta, s, b) => shake256(cat(s, Uint8Array.of(b)), 64 * eta);

  /* ---- NTT (Alg. 9-12) ---- */
  const bitrev7 = i => parseInt(i.toString(2).padStart(7, "0").split("").reverse().join(""), 2);
  const powmod = (b, e) => { let r = 1; b %= Q; while (e) { if (e & 1) r = r * b % Q; b = b * b % Q; e >>= 1; } return r; };
  const ZETAS = Array.from({ length: 128 }, (_, i) => powmod(17, bitrev7(i)));
  const GAMMAS = Array.from({ length: 128 }, (_, i) => powmod(17, 2 * bitrev7(i) + 1));
  function ntt(f) {
    const a = f.slice(); let i = 1;
    for (let len = 128; len >= 2; len >>= 1)
      for (let s = 0; s < N; s += 2 * len) {
        const z = ZETAS[i++];
        for (let j = s; j < s + len; j++) { const t = z * a[j + len] % Q; a[j + len] = mod(a[j] - t); a[j] = (a[j] + t) % Q; }
      }
    return a;
  }
  function nttInv(fh) {
    const a = fh.slice(); let i = 127;
    for (let len = 2; len <= 128; len <<= 1)
      for (let s = 0; s < N; s += 2 * len) {
        const z = ZETAS[i--];
        for (let j = s; j < s + len; j++) { const t = a[j]; a[j] = (t + a[j + len]) % Q; a[j + len] = mod(z * (a[j + len] - t)); }
      }
    return a.map(x => x * 3303 % Q);
  }
  function mulNTT(f, g) {
    const h = new Array(N);
    for (let i = 0; i < 128; i++) {
      const [a0, a1, b0, b1] = [f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]];
      h[2 * i] = (a0 * b0 + (a1 * b1 % Q) * GAMMAS[i]) % Q;
      h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
    }
    return h;
  }
  const add = (f, g) => f.map((x, i) => (x + g[i]) % Q);
  const sub = (f, g) => f.map((x, i) => mod(x - g[i]));
  function mulSchoolbook(f, g) {
    const c = new Array(N).fill(0);
    for (let i = 0; i < N; i++) if (f[i]) for (let j = 0; j < N; j++) {
      const k = i + j, p = f[i] * g[j];
      if (k < N) c[k] += p; else c[k - N] -= p;
    }
    return c.map(mod);
  }

  /* ---- encoding and compression (Alg. 3-6, eq. 4.7-4.8) ---- */
  function byteEncode(d, f) {
    const out = new Uint8Array(32 * d); let bit = 0;
    for (let i = 0; i < N; i++) { let a = f[i]; for (let j = 0; j < d; j++, bit++) { out[bit >> 3] |= (a & 1) << (bit & 7); a >>= 1; } }
    return out;
  }
  function byteDecode(d, b) {
    const m = d === 12 ? Q : 1 << d, f = new Array(N); let bit = 0;
    for (let i = 0; i < N; i++) { let a = 0; for (let j = 0; j < d; j++, bit++) a |= ((b[bit >> 3] >> (bit & 7)) & 1) << j; f[i] = a % m; }
    return f;
  }
  const compress = (d, x) => Math.floor((mod(x) * 2 ** (d + 1) + Q) / (2 * Q)) % (1 << d);
  const decompress = (d, y) => Math.floor((2 * Q * y + 2 ** d) / 2 ** (d + 1));

  /* ---- sampling (Alg. 7-8) ---- */
  function sampleNTT(seed) {
    const sq = shake128(seed), a = [];
    while (a.length < N) {
      const c = sq(3), d1 = c[0] + 256 * (c[1] & 15), d2 = (c[1] >> 4) + 16 * c[2];
      if (d1 < Q) a.push(d1);
      if (d2 < Q && a.length < N) a.push(d2);
    }
    return a;
  }
  function cbd(eta, b) {
    const f = new Array(N);
    const bit = k => (b[k >> 3] >> (k & 7)) & 1;
    for (let i = 0; i < N; i++) {
      let x = 0, y = 0;
      for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); }
      f[i] = mod(x - y);
    }
    return f;
  }
  const matrix = (rho, k) => Array.from({ length: k }, (_, i) => Array.from({ length: k }, (_, j) => sampleNTT(cat(rho, Uint8Array.of(j, i)))));
  const dot = (a, b) => a.reduce((acc, x, j) => add(acc, mulNTT(x, b[j])), new Array(N).fill(0));

  /* ---- parameter sets (Table 2) ---- */
  const PARAMS = {
    "ML-KEM-512": { k: 2, eta1: 3, eta2: 2, du: 10, dv: 4 },
    "ML-KEM-768": { k: 3, eta1: 2, eta2: 2, du: 10, dv: 4 },
    "ML-KEM-1024": { k: 4, eta1: 2, eta2: 2, du: 11, dv: 5 },
  };
  for (const [name, p] of Object.entries(PARAMS)) Object.assign(p, {
    name, ek: 384 * p.k + 32, dk: 768 * p.k + 96, ct: 32 * (p.du * p.k + p.dv) });

  /* ---- K-PKE (Alg. 13-15), with intermediate values for the explainer ---- */
  function kpkeKeyGen(p, d) {
    const k = p.k, [rho, sigma] = G(cat(d, Uint8Array.of(k)));
    const A = matrix(rho, k);
    const s = [], e = [];
    for (let n = 0; n < k; n++) s.push(cbd(p.eta1, PRF(p.eta1, sigma, n)));
    for (let n = k; n < 2 * k; n++) e.push(cbd(p.eta1, PRF(p.eta1, sigma, n)));
    const sh = s.map(ntt), eh = e.map(ntt);
    const th = A.map((row, i) => add(dot(row, sh), eh[i]));
    const ek = cat(...th.map(t => byteEncode(12, t)), rho);
    const dk = cat(...sh.map(x => byteEncode(12, x)));
    return { ek, dk, rho, sigma, A, s, e, th };
  }
  function kpkeEncrypt(p, ek, m, r) {
    const k = p.k;
    const th = Array.from({ length: k }, (_, i) => byteDecode(12, ek.subarray(384 * i, 384 * (i + 1))));
    const A = matrix(ek.subarray(384 * k), k);
    let n = 0; const y = [], e1 = [];
    for (let i = 0; i < k; i++) y.push(cbd(p.eta1, PRF(p.eta1, r, n++)));
    for (let i = 0; i < k; i++) e1.push(cbd(p.eta2, PRF(p.eta2, r, n++)));
    const e2 = cbd(p.eta2, PRF(p.eta2, r, n));
    const yh = y.map(ntt);
    const AT = A[0].map((_, j) => A.map(row => row[j]));
    const u = AT.map((row, i) => add(nttInv(dot(row, yh)), e1[i]));
    const mu = byteDecode(1, m).map(b => decompress(1, b));
    const v = add(add(nttInv(dot(th, yh)), e2), mu);
    return cat(...u.map(x => byteEncode(p.du, x.map(c => compress(p.du, c)))), byteEncode(p.dv, v.map(c => compress(p.dv, c))));
  }
  function kpkeDecryptW(p, dk, c) {
    const k = p.k, c1len = 32 * p.du * k;
    const u = Array.from({ length: k }, (_, i) => byteDecode(p.du, c.subarray(32 * p.du * i, 32 * p.du * (i + 1))).map(y => decompress(p.du, y)));
    const v = byteDecode(p.dv, c.subarray(c1len)).map(y => decompress(p.dv, y));
    const sh = Array.from({ length: k }, (_, i) => byteDecode(12, dk.subarray(384 * i, 384 * (i + 1))));
    return sub(v, nttInv(dot(sh, u.map(ntt))));
  }
  const kpkeDecrypt = (p, dk, c) => byteEncode(1, kpkeDecryptW(p, dk, c).map(x => compress(1, x)));

  /* ---- input checks (§7.2, §7.3) ---- */
  function checkEk(p, ek) {
    if (ek.length !== p.ek) return "wrong length";
    const t = ek.subarray(0, 384 * p.k);
    return eq(cat(...Array.from({ length: p.k }, (_, i) => byteEncode(12, byteDecode(12, t.subarray(384 * i, 384 * (i + 1)))))), t)
      ? null : "fails the modulus check";
  }
  function checkDk(p, dk) {
    if (dk.length !== p.dk) return "wrong length";
    const k = p.k;
    return eq(H(dk.subarray(384 * k, 768 * k + 32)), dk.subarray(768 * k + 32, 768 * k + 64)) ? null : "fails the hash check";
  }

  /* ---- ML-KEM (Alg. 16-21) ---- */
  function keygenInternal(p, d, z) {
    const r = kpkeKeyGen(p, d);
    return { ...r, dkPke: r.dk, dk: cat(r.dk, r.ek, H(r.ek), z), z, d };
  }
  function encapsInternal(p, ek, m) {
    const [K, r] = G(cat(m, H(ek)));
    return { K, r, m, hek: H(ek), ct: kpkeEncrypt(p, ek, m, r) };
  }
  function decapsInternal(p, dk, c) {
    const k = p.k;
    const dkPke = dk.subarray(0, 384 * k), ek = dk.subarray(384 * k, 768 * k + 32);
    const h = dk.subarray(768 * k + 32, 768 * k + 64), z = dk.subarray(768 * k + 64);
    const w = kpkeDecryptW(p, dkPke, c);
    const m2 = byteEncode(1, w.map(x => compress(1, x)));
    const [K2, r2] = G(cat(m2, h));
    const Kbar = J(cat(z, c));
    const c2 = kpkeEncrypt(p, ek, m2, r2);
    const same = eq(c, c2);
    const mu = byteDecode(1, m2).map(b => decompress(1, b));
    let diff = 0; for (let i = 0; i < c.length; i++) if (c[i] !== c2[i]) diff++;
    return { K: same ? K2 : Kbar, K2, Kbar, m2, same, bytesDiffer: diff, noise: w.map((x, i) => centered(x - mu[i])) };
  }
  const rand = n => { const b = new Uint8Array(n); (root.crypto || require("crypto").webcrypto).getRandomValues(b); return b; };

  const api = {
    Q, N, PARAMS, ZETAS, GAMMAS, sha3_256, sha3_512, shake128, shake256, H, J, G, PRF,
    ntt, nttInv, mulNTT, mulSchoolbook, add, sub, byteEncode, byteDecode, compress, decompress,
    sampleNTT, cbd, kpkeKeyGen, kpkeEncrypt, kpkeDecrypt, kpkeDecryptW, checkEk, checkDk,
    keygenInternal, encapsInternal, decapsInternal, cat, eq, hex, unhex, centered, rand,
    keygen: p => keygenInternal(p, rand(32), rand(32)),
    encaps: (p, ek) => { const e = checkEk(p, ek); if (e) throw new Error("encapsulation key " + e); return encapsInternal(p, ek, rand(32)); },
    decaps: (p, dk, c) => { const e = checkDk(p, dk); if (e) throw new Error("decapsulation key " + e); if (c.length !== p.ct) throw new Error("wrong ciphertext length"); return decapsInternal(p, dk, c); },
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.MLKEM = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
