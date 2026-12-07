/* Fake crypto for the link fuzzer: deterministic and checkable, NOT cryptography.
 * "SHA-256" is an FNV-1a based 32-byte mix; HMAC = H(key || 0x5C || data); "GCM" = XOR
 * with a keystream from H(key || nonce) and a 16-byte tag H(key || nonce || aad || ct).
 * It only has to behave like the real thing for the protocol logic: same inputs, same
 * outputs; a wrong key, nonce, AAD, ciphertext or tag fails. */
#include "fuzz_stubs.h"
#include "fuzz_model.h"

#include <string.h>

static void mix(const uint8_t *const parts[], const size_t lens[], int n, uint8_t out[32])
{
  for (int r = 0; r < 4; r++) {
    uint64_t h = 1469598103934665603ull ^ (uint64_t)(r * 0x9E3779B97F4A7C15ull);
    for (int k = 0; k < n; k++) {
      for (size_t i = 0; i < lens[k]; i++) { h ^= parts[k][i]; h *= 1099511628211ull; }
      h ^= (uint64_t)lens[k] * 0xFF51AFD7ED558CCDull;           /* length separates the parts */
      h *= 1099511628211ull;
    }
    for (int i = 0; i < 8; i++) out[r * 8 + i] = (uint8_t)(h >> (8 * i));
  }
}

bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN])
{
  const uint8_t *p[1] = { data };
  size_t l[1] = { len };
  mix(p, l, 1, out);
  return true;
}

bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN])
{
  static const uint8_t sep = 0x5C;
  const uint8_t *p[3] = { key, &sep, data };
  size_t l[3] = { key_len, 1, len };
  mix(p, l, 3, out);
  return true;
}

static void stream(const uint8_t key[32], const uint8_t nonce[12], uint8_t *buf, size_t len)
{
  uint8_t blk[32];
  for (size_t off = 0; off < len; off += 32) {
    uint8_t cnt[4] = { (uint8_t)(off >> 5), (uint8_t)(off >> 13), 0, 0 };
    const uint8_t *p[3] = { key, nonce, cnt };
    size_t l[3] = { 32, 12, 4 };
    mix(p, l, 3, blk);
    for (size_t i = 0; i < 32 && off + i < len; i++) buf[off + i] ^= blk[i];
  }
}

static void tag_of(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_len, const void *ct,
                   size_t len, uint8_t tag[16])
{
  uint8_t h[32];
  const uint8_t *p[4] = { key, nonce, aad, ct };
  size_t l[4] = { 32, 12, aad_len, len };
  mix(p, l, 4, h);
  memcpy(tag, h, 16);
}

bool crypto_gcm_encrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        uint8_t tag[CRYPTO_GCM_TAG])
{
  memmove(out, in, len);
  stream(key, nonce, out, len);
  tag_of(key, nonce, aad, aad_len, out, len, tag);
  return true;
}

bool crypto_gcm_decrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        const uint8_t tag[CRYPTO_GCM_TAG])
{
  uint8_t t[16];
  tag_of(key, nonce, aad, aad_len, in, len, t);
  if (memcmp(t, tag, 16) != 0) return false;
  memmove(out, in, len);
  stream(key, nonce, out, len);
  return true;
}

/* ---- fake P-256 ---------------------------------------------------------- */
void fake_pub_of(const uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB])
{
  static const char tag[] = "pub";
  const uint8_t *p[2] = { (const uint8_t *)tag, d };
  size_t l[2] = { 3, 32 };
  pub[0] = 0x04;
  mix(p, l, 2, pub + 1);
  const uint8_t *q[1] = { pub + 1 };
  size_t m[1] = { 32 };
  mix(q, m, 1, pub + 33);
}

bool ecc_p256_keygen(uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB])
{
  static uint32_t n;
  n++;
  memset(d, 0, ECC_P256_LEN);
  memcpy(d, &n, sizeof(n));
  d[31] = 0xD5;                                   /* device keys differ from the harness's */
  fake_pub_of(d, pub);
  return true;
}

bool ecc_p256_pub_ok(const uint8_t pub[ECC_P256_PUB]) { return pub[0] == 0x04; }

bool ecc_p256_ecdh(const uint8_t d[ECC_P256_LEN], const uint8_t peer[ECC_P256_PUB], uint8_t secret[ECC_P256_LEN])
{
  if (!ecc_p256_pub_ok(peer)) return false;
  uint8_t mine[ECC_P256_PUB];
  fake_pub_of(d, mine);
  const uint8_t *a = mine, *b = peer;
  if (memcmp(a, b, ECC_P256_PUB) > 0) { a = peer; b = mine; }
  const uint8_t *p[2] = { a, b };
  size_t l[2] = { ECC_P256_PUB, ECC_P256_PUB };
  mix(p, l, 2, secret);
  return true;
}
