/* See crypto.h. HAL2 AES takes keys and IVs as big-endian 32-bit words;
 * byte-array data is fed with byte swapping. */
#include "crypto.h"

#include <string.h>

#include "main.h"
#include "mx_aes.h"
#include "mx_hash.h"
#include "mx_rng.h"
#include "mx_saes.h"
#include "secret_ram.h"

#define TIMEOUT_MS  100u

void crypto_wipe(void *p, size_t len)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (len--) *v++ = 0;
}

bool crypto_equal(const void *a, const void *b, size_t len)
{
  const uint8_t *x = a, *y = b;
  uint8_t d = 0;
  for (size_t i = 0; i < len; i++) d |= (uint8_t)(x[i] ^ y[i]);
  return d == 0u;
}

static void be_words(const uint8_t *in, uint32_t *w, size_t nwords)
{
  for (size_t i = 0; i < nwords; i++) {
    w[i] = ((uint32_t)in[4 * i] << 24) | ((uint32_t)in[4 * i + 1] << 16) |
           ((uint32_t)in[4 * i + 2] << 8) | in[4 * i + 3];
  }
}

/* ------------------------------------------------------------------ */

static crypto_rng_stats_t rng_stats;

void crypto_rng_get_stats(crypto_rng_stats_t *st)
{
  *st = rng_stats;
}

/* RNG with the error management of RM0522 §26 / ES0677 RNG1_ES_2: on a seed
 * error the HAL returns HAL_ERROR and stays in its error state until
 * HAL_RNG_RecoverSeedError() is called (st-errata.md IV-ERR-011). */
static bool rng_words(uint32_t *w, uint32_t n)
{
  hal_rng_handle_t *h = mx_rng_gethandle();
  for (int attempt = 0; attempt < 4; attempt++) {
    hal_status_t r = HAL_RNG_GenerateRandomNumber(h, w, n, TIMEOUT_MS);
    if (r == HAL_OK) {
      return true;
    }
    rng_stats.errors++;
    rng_stats.last_status = (uint32_t)r;
    rng_stats.last_sr = RNG->SR;
    if (HAL_RNG_RecoverSeedError(h) == HAL_OK) {
      rng_stats.recoveries++;
    }
  }
  rng_stats.failures++;
  return false;
}

/* Up to 64 words per HAL call (the HAL enables and disables the RNG around every call).
 * Throughput is set by ST's candidate NIST configuration (RNG_CR 0x08451F00: CLKDIV /32, the
 * noise source runs at 1.5 MHz): about 86 us per word, 22 ms per KB. A GCM nonce (3 words)
 * costs ~0.3 ms; AES-256-GCM itself is ~0.4 ms per KB ('selftest bench'). */
bool crypto_random(void *buf, size_t len)
{
  uint8_t *p = buf;
  while (len > 0u) {
    uint32_t w[64];
    uint32_t nw = (uint32_t)((len + 3u) / 4u);
    if (nw > 64u) nw = 64u;
    if (!rng_words(w, nw)) {
      crypto_wipe(w, sizeof(w));
      return false;
    }
    size_t n = len < sizeof(w) ? len : sizeof(w);
    memcpy(p, w, n);
    crypto_wipe(w, sizeof(w));
    p += n;
    len -= n;
  }
  return true;
}

static bool hash(hal_hash_algo_t algo, const void *data, size_t len, uint8_t *out, uint32_t out_len)
{
  hal_hash_handle_t *h = mx_hash_gethandle();
  hal_hash_config_t cfg = { .data_swapping = HAL_HASH_DATA_SWAP_BYTE, .algorithm = algo };
  uint32_t got = 0;
  if (HAL_HASH_SetConfig(h, &cfg) != HAL_OK) return false;
  if (HAL_HASH_Compute(h, data, (uint32_t)len, out, out_len, &got, TIMEOUT_MS) != HAL_OK) return false;
  return got == out_len;
}

static bool hmac(hal_hash_algo_t algo, const void *key, size_t key_len, const void *data, size_t len,
                 uint8_t *out, uint32_t out_len)
{
  hal_hash_handle_t *h = mx_hash_gethandle();
  hal_hash_hmac_config_t cfg = {
    .data_swapping = HAL_HASH_DATA_SWAP_BYTE,
    .algorithm = algo,
    .p_hmac_key = (uint8_t *)key,
    .key_size_byte = (uint32_t)key_len,
  };
  uint32_t got = 0;
  if (HAL_HASH_HMAC_SetConfig(h, &cfg) != HAL_OK) return false;
  if (HAL_HASH_HMAC_Compute(h, data, (uint32_t)len, out, out_len, &got, TIMEOUT_MS) != HAL_OK) return false;
  return got == out_len;
}

bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN])
{
  return hash(HAL_HASH_ALGO_SHA256, data, len, out, CRYPTO_SHA256_LEN);
}

bool crypto_hmac_sha1(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[CRYPTO_SHA1_LEN])
{
  return hmac(HAL_HASH_ALGO_SHA1, key, key_len, data, len, out, CRYPTO_SHA1_LEN);
}

bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA256_LEN])
{
  return hmac(HAL_HASH_ALGO_SHA256, key, key_len, data, len, out, CRYPTO_SHA256_LEN);
}

bool crypto_hmac_sha512(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA512_LEN])
{
  return hmac(HAL_HASH_ALGO_SHA512, key, key_len, data, len, out, CRYPTO_SHA512_LEN);
}

/* ------------------------------------------------------------------ */
/* AES-256-GCM                                                         */

#define GCM_AAD_MAX 64u
#define GCM_DATA_MAX 4096u

/* HAL2 AES reads/writes the last partial 32-bit word of the data in full,
 * i.e. up to 3 bytes past the end of the buffers, and those bytes enter the
 * GHASH (st-errata.md IV-ERR-010). Data is therefore processed in a work
 * buffer that is zero-padded to a 16-byte multiple. */
static uint8_t gcm_work[GCM_DATA_MAX] SECRET_RAM;

/* Diagnostics: step (1 config, 2 key, 3 swap, 4 data, 5 tag, 6 compare) and HAL status of the last failure. */
static volatile uint32_t last_err;
uint32_t crypto_last_error(void) { return last_err; }
#define FAIL(step, st) do { last_err = ((uint32_t)(step) << 8) | (uint32_t)(st); } while (0)

static bool gcm(bool enc, const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_len,
                const void *in, void *out, size_t len, uint8_t tag_out[16])
{
  hal_aes_handle_t *h = mx_aes_gethandle();
  uint32_t k[8], iv[4], aadw[GCM_AAD_MAX / 4u], t[4];
  bool ok = false;

  if (aad_len > GCM_AAD_MAX || len > GCM_DATA_MAX) return false;
  size_t padded = (len + 15u) & ~(size_t)15u;
  memset(gcm_work, 0, padded);
  if (len) memcpy(gcm_work, in, len);
  be_words(key, k, 8);
  be_words(nonce, iv, 3);
  iv[3] = 2u;                                  /* counter of the first data block */
  memset(aadw, 0, sizeof(aadw));
  if (aad_len) memcpy(aadw, aad, aad_len);     /* raw bytes, swapped by the peripheral */

  hal_aes_gcm_config_t cfg = { .p_init_vect = iv, .p_header = aad_len ? aadw : NULL,
                               .header_size_byte = (uint32_t)aad_len };
  /* Swapping must be set after the algorithm config (SetConfig rewrites CR). */
  hal_status_t r;
  if ((r = HAL_AES_GCM_GMAC_SetConfig(h, &cfg)) != HAL_OK) {
    FAIL(1, r);
  } else if ((r = HAL_AES_SetNormalKey(h, HAL_AES_KEY_SIZE_256BIT, k)) != HAL_OK) {
    FAIL(2, r);
  } else if ((r = HAL_AES_SetDataSwapping(h, HAL_AES_DATA_SWAPPING_BYTE)) != HAL_OK) {
    FAIL(3, r);
  } else {
    /* Called also for len = 0 (GMAC / tombstones): the HAL needs the call
     * before it can generate the tag. */
    r = enc ? HAL_AES_Encrypt(h, gcm_work, (uint16_t)len, gcm_work, TIMEOUT_MS)
            : HAL_AES_Decrypt(h, gcm_work, (uint16_t)len, gcm_work, TIMEOUT_MS);
    if (r != HAL_OK) {
      FAIL(4, r);
    } else if ((r = HAL_AES_GCM_GenerateAuthTAG(h, t, TIMEOUT_MS)) != HAL_OK) {
      FAIL(5, r);
    } else {
      if (len) memcpy(out, gcm_work, len);
      memcpy(tag_out, t, 16);                  /* tag comes out in data (byte-swapped) order */
      ok = true;
    }
  }
  crypto_wipe(k, sizeof(k));
  crypto_wipe(t, sizeof(t));
  crypto_wipe(gcm_work, padded);
  return ok;
}

bool crypto_gcm_encrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        uint8_t tag[CRYPTO_GCM_TAG])
{
  return gcm(true, key, nonce, aad, aad_len, in, out, len, tag);
}

bool crypto_gcm_decrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        const uint8_t tag[CRYPTO_GCM_TAG])
{
  uint8_t t[16];
  bool ok = gcm(false, key, nonce, aad, aad_len, in, out, len, t);
  if (ok && !crypto_equal(t, tag, 16)) {
    FAIL(6, 0);
    ok = false;
  }
  if (!ok) crypto_wipe(out, len);
  crypto_wipe(t, sizeof(t));
  return ok;
}

/* ------------------------------------------------------------------ */
/* SAES with the derived hardware unique key                          */

bool crypto_dhuk_ecb(const void *in, void *out, size_t len)
{
  hal_aes_handle_t *h = mx_saes_gethandle();
  if (len == 0u || (len % 16u) != 0u || len > 65520u) return false;
  return HAL_AES_ECB_SetConfig(h) == HAL_OK &&
         HAL_AES_SetHWKey(h, HAL_AES_KEY_SIZE_256BIT, HAL_AES_KEY_SELECT_DHUK, HAL_AES_KEY_MODE_NORMAL) == HAL_OK &&
         HAL_AES_SetDataSwapping(h, HAL_AES_DATA_SWAPPING_BYTE) == HAL_OK &&
         HAL_AES_Encrypt(h, in, (uint16_t)len, out, TIMEOUT_MS) == HAL_OK;
}
