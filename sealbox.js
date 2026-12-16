// Sealed box (libsodium crypto_box_seal) on top of tweetnacl, for GitHub secrets.
// sealbox(message Uint8Array, publicKey Uint8Array) -> Uint8Array
(function (root) {
  const M = (1n << 64n) - 1n;
  const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
              0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
  const S = [[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
    [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
    [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
    [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
    [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]];
  const rot = (x, n) => ((x >> n) | (x << (64n - n))) & M;
  function blake2b(input, outlen) {
    const h = IV.slice(); h[0] ^= 0x01010000n ^ BigInt(outlen);
    const blocks = Math.max(1, Math.ceil(input.length / 128));
    for (let b = 0; b < blocks; b++) {
      const last = b === blocks - 1, m = [];
      for (let i = 0; i < 16; i++) {
        let w = 0n;
        for (let j = 7; j >= 0; j--) { const k = b * 128 + i * 8 + j; w = (w << 8n) | BigInt(k < input.length ? input[k] : 0); }
        m.push(w);
      }
      const t = BigInt(last ? input.length : (b + 1) * 128);
      const v = h.concat(IV); v[12] ^= t & M; v[13] ^= t >> 64n; if (last) v[14] ^= M;
      const G = (a, b2, c, d, x, y) => {
        v[a] = (v[a] + v[b2] + x) & M; v[d] = rot(v[d] ^ v[a], 32n);
        v[c] = (v[c] + v[d]) & M; v[b2] = rot(v[b2] ^ v[c], 24n);
        v[a] = (v[a] + v[b2] + y) & M; v[d] = rot(v[d] ^ v[a], 16n);
        v[c] = (v[c] + v[d]) & M; v[b2] = rot(v[b2] ^ v[c], 63n);
      };
      for (let r = 0; r < 12; r++) {
        const s = S[r % 10];
        G(0,4,8,12,m[s[0]],m[s[1]]); G(1,5,9,13,m[s[2]],m[s[3]]); G(2,6,10,14,m[s[4]],m[s[5]]); G(3,7,11,15,m[s[6]],m[s[7]]);
        G(0,5,10,15,m[s[8]],m[s[9]]); G(1,6,11,12,m[s[10]],m[s[11]]); G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
      }
      for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }
    const out = new Uint8Array(outlen);
    for (let i = 0; i < outlen; i++) out[i] = Number((h[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
    return out;
  }
  function sealbox(msg, pk) {
    const nacl = root.nacl, e = nacl.box.keyPair();
    const n = new Uint8Array(64); n.set(e.publicKey); n.set(pk, 32);
    const c = nacl.box(msg, blake2b(n, 24), pk, e.secretKey);
    const out = new Uint8Array(32 + c.length); out.set(e.publicKey); out.set(c, 32);
    return out;
  }
  root.sealbox = sealbox; root.blake2b = blake2b;
})(typeof window !== "undefined" ? window : globalThis);
