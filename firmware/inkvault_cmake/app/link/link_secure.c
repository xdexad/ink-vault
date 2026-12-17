/* Companion link v4: pairing + SECURE (see link_secure.h).
 *
 * Pairing is commit-then-reveal: the host first commits to its key with
 * H = SHA-256("IV-COMMIT" || host_pub), gets the device's ephemeral key, then
 * reveals host_pub. Neither side can choose its key after seeing the other's, so
 * a man in the middle cannot grind keys until the 6-digit SAS matches. The owner
 * compares the SAS on the e-paper with the host's and holds B4.
 *
 * Keys: HKDF-SHA256(ECDH secret, salt = host_pub || dev_pub, info = "InkVault
 * link v4") -> 32 B host->device, 32 B device->host. The private scalar and the
 * shared secret are wiped right after HKDF; the session keys on lock, USB reset,
 * port close, a failed pairing or counter exhaustion.
 *
 * v5, paired computers: the same ECDH secret also gives a 32-byte pair key
 * (info "InkVault pair key v5"), stored in the vault once the owner confirms the
 * pairing (link_pairs.c). PAIR_RESUME then opens a session without asking:
 * host sends id (8) + nonce_h (16), the device answers nonce_d (16), and both
 * derive the session keys with HKDF(pair key, salt = nonce_h || nonce_d,
 * info = "InkVault link v5 resume"). Only a holder of the pair key can use that
 * session; until its first authentic frame another PAIR_RESUME or PAIR_COMMIT
 * may replace it (a stranger's resume cannot lock out the owner's computer). */
#include "link_secure.h"

#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "ecc_p256.h"
#include "link.h"
#include "kconfirm.h"
#include "kernel.h"
#include "link_pairs.h"
#include "main.h"
#include "rtc_clock.h"
#include "vault.h"
#include "secret_ram.h"

typedef enum { S_NONE = 0, S_COMMITTED, S_ASK, S_PAIRED } sstate_t;

static struct {
  sstate_t st;
  uint8_t h[32];                       /* the host's commitment */
  uint8_t d[ECC_P256_LEN];             /* device private scalar (until HKDF) */
  uint8_t dev_pub[ECC_P256_PUB];
  uint8_t k_hd[32], k_dh[32];
  uint32_t rx_ctr, tx_ctr;
  char sas[8];
  bool pair_poll_due;                  /* the outcome POLL may still come plain */
  bool proven;                         /* the owner confirmed it, or an authentic frame came */
  uint8_t pk[LINK_PAIR_KEY_LEN];       /* pair key of a pairing waiting for the owner */
} x SECRET_RAM;

static bool ever_paired;               /* since boot; survives wipe() on purpose */
static uint32_t strangers;              /* unknown computers turned away: resume of a forgotten pairing, a refusal */
static bool refusal_poll_due;          /* a refused pairing: its outcome POLL (4) may still come plain */

static void wipe(void)
{
  crypto_wipe(&x, sizeof(x));          /* a waiting question is withdrawn by link_poll() */
  x.st = S_NONE;
}

static void put32le(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32le(const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void nonce_of(uint8_t dir, uint32_t ctr, uint8_t n[CRYPTO_GCM_NONCE])
{
  memset(n, 0, CRYPTO_GCM_NONCE);
  n[0] = dir;
  n[8] = (uint8_t)(ctr >> 24); n[9] = (uint8_t)(ctr >> 16); n[10] = (uint8_t)(ctr >> 8); n[11] = (uint8_t)ctr;
}

/* SHA-256(tag || a || b) */
static bool sha_tagged(const char *tag, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                       uint8_t out[CRYPTO_SHA256_LEN])
{
  uint8_t buf[16 + 2 * ECC_P256_PUB];
  size_t tl = strlen(tag);
  if (tl + al + bl > sizeof(buf)) return false;
  memcpy(buf, tag, tl);
  memcpy(buf + tl, a, al);
  if (bl) memcpy(buf + tl + al, b, bl);
  bool ok = crypto_sha256(buf, tl + al + bl, out);
  crypto_wipe(buf, sizeof(buf));
  return ok;
}

/* RFC 5869 HKDF-SHA256 with a 32-byte input key, 32 or 64 bytes of output. */
static bool hkdf(const uint8_t *salt, size_t sl, const uint8_t ikm[32], const char *info, uint8_t *okm, size_t n)
{
  uint8_t prk[32], buf[32 + 32];
  size_t il = strlen(info);
  if (il + 1u > 32u || (n != 32u && n != 64u)) return false;
  bool ok = crypto_hmac_sha256(salt, sl, ikm, 32, prk);
  memcpy(buf, info, il);                                  /* T1 = HMAC(PRK, info || 0x01) */
  buf[il] = 1u;
  ok = ok && crypto_hmac_sha256(prk, 32, buf, il + 1u, okm);
  if (n == 64u) {
    memcpy(buf, okm, 32);                                 /* T2 = HMAC(PRK, T1 || info || 0x02) */
    memcpy(buf + 32, info, il);
    buf[32 + il] = 2u;
    ok = ok && crypto_hmac_sha256(prk, 32, buf, 32 + il + 1u, okm + 32);
  }
  crypto_wipe(prk, sizeof(prk));
  crypto_wipe(buf, sizeof(buf));
  return ok;
}

static bool hkdf64(const uint8_t *salt, size_t sl, const uint8_t ikm[32], uint8_t okm[64])
{
  return hkdf(salt, sl, ikm, "InkVault link v4", okm, 64);
}

/* A session that may be replaced: none, or one nobody has used or confirmed yet. */
static bool replaceable(void)
{
  return x.st == S_NONE || x.st == S_COMMITTED || (x.st == S_PAIRED && !x.proven);
}

uint8_t link_secure_commit(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  *olen = 0;
  if (len != 32u) return LINK_ERR_LENGTH;
  if (vault_key() == NULL) return LINK_ERR_LOCKED;        /* pair only with an unlocked device */
  if (!replaceable()) return LINK_ERR_BUSY;              /* no teardown by a plain request */
  wipe();
  refusal_poll_due = false;
  if (!ecc_p256_keygen(x.d, x.dev_pub)) {
    wipe();
    return LINK_ERR_DEVICE;
  }
  memcpy(x.h, p, 32);
  x.st = S_COMMITTED;
  memcpy(out, x.dev_pub, ECC_P256_PUB);
  *olen = ECC_P256_PUB;
  return LINK_OK;
}

uint8_t link_secure_reveal(const uint8_t *p, uint16_t len, char sas_out[LINK_SECURE_SAS_LEN])
{
  memset(sas_out, 0, LINK_SECURE_SAS_LEN);
  if (len != ECC_P256_PUB) return LINK_ERR_LENGTH;
  if (x.st != S_COMMITTED) return LINK_ERR_NO_REQUEST;
  uint8_t hh[32], secret[32], okm[64], salt[2 * ECC_P256_PUB], sas[32];
  if (!sha_tagged("IV-COMMIT", p, ECC_P256_PUB, NULL, 0, hh) || !crypto_equal(hh, x.h, 32)) {
    wipe();                                               /* one reveal per commit */
    return LINK_ERR_AUTH;
  }
  bool ok = ecc_p256_ecdh(x.d, p, secret);
  crypto_wipe(x.d, sizeof(x.d));
  memcpy(salt, p, ECC_P256_PUB);
  memcpy(salt + ECC_P256_PUB, x.dev_pub, ECC_P256_PUB);
  ok = ok && hkdf64(salt, sizeof(salt), secret, okm) && sha_tagged("IV-SAS", p, ECC_P256_PUB, x.dev_pub, ECC_P256_PUB, sas);
  ok = ok && hkdf(salt, sizeof(salt), secret, "InkVault pair key v5", x.pk, sizeof(x.pk));
  crypto_wipe(secret, sizeof(secret));
  if (!ok) {
    crypto_wipe(okm, sizeof(okm));
    wipe();
    return LINK_ERR_VALUE;                                /* not a valid P-256 point */
  }
  memcpy(x.k_hd, okm, 32);
  memcpy(x.k_dh, okm + 32, 32);
  crypto_wipe(okm, sizeof(okm));
  uint32_t v = ((uint32_t)sas[0] << 24) | ((uint32_t)sas[1] << 16) | ((uint32_t)sas[2] << 8) | sas[3];
  snprintf(x.sas, sizeof(x.sas), "%06lu", (unsigned long)(v % 1000000uL));
  memcpy(sas_out, x.sas, LINK_SECURE_SAS_LEN);
  x.st = S_ASK;
  return LINK_PENDING;
}

void link_secure_pair_abort(void)
{
  if (x.st == S_ASK) wipe();
}

uint8_t link_secure_open(uint8_t seq, const uint8_t *p, uint16_t len, uint8_t *icmd, uint8_t *inner, uint16_t *ilen,
                         uint32_t *ctr)
{
  if (x.st != S_PAIRED) return LINK_ERR_NO_SESSION;       /* never parsed as plain */
  if (len < LINK_SECURE_OVERHEAD) return LINK_ERR_LENGTH;
  uint32_t c = get32le(p);
  if (c <= x.rx_ctr) return LINK_ERR_FRAME;               /* replay or reorder: before any crypto */
  uint16_t n = (uint16_t)(len - 4u - CRYPTO_GCM_TAG);
  uint8_t nonce[CRYPTO_GCM_NONCE], aad[2] = { LINK_CMD_SECURE, seq };
  nonce_of(0u, c, nonce);
  static uint8_t plain[LINK_MAX_PAYLOAD] SECRET_RAM;
  if (!crypto_gcm_decrypt(x.k_hd, nonce, aad, sizeof(aad), p + 4, plain, n, p + 4 + n)) return LINK_ERR_FRAME;
  if (c == 0xFFFFFFFFuL) {                                /* exhausted — only an authentic frame */
    crypto_wipe(plain, sizeof(plain));                    /* ends the session (no unauthenticated teardown) */
    wipe();
    return LINK_ERR_FRAME;
  }
  x.rx_ctr = c;
  x.pair_poll_due = false;
  x.proven = true;
  *ctr = c;
  *icmd = plain[0];
  *ilen = (uint16_t)(n - 1u);
  memcpy(inner, plain + 1, *ilen);
  crypto_wipe(plain, sizeof(plain));
  return LINK_OK;
}

bool link_secure_seal(uint8_t seq, uint32_t req_ctr, uint8_t status, const uint8_t *data, uint16_t dlen, uint8_t *out,
                      uint16_t *olen)
{
  if (x.st != S_PAIRED || x.tx_ctr >= 0xFFFFFFFEuL || 4u + 1u + dlen + CRYPTO_GCM_TAG > LINK_MAX_PAYLOAD) return false;
  uint32_t c = ++x.tx_ctr;
  uint8_t nonce[CRYPTO_GCM_NONCE], aad[6] = { (uint8_t)(LINK_CMD_SECURE | 0x80u), seq, 0, 0, 0, 0 };
  put32le(&aad[2], req_ctr);                              /* bound to its request */
  nonce_of(1u, c, nonce);
  static uint8_t plain[LINK_MAX_PAYLOAD] SECRET_RAM;
  plain[0] = status;
  if (dlen) memcpy(plain + 1, data, dlen);
  put32le(out, c);
  bool ok = crypto_gcm_encrypt(x.k_dh, nonce, aad, sizeof(aad), plain, out + 4, 1u + dlen, out + 5 + dlen);
  crypto_wipe(plain, sizeof(plain));
  *olen = ok ? (uint16_t)(4u + 1u + dlen + CRYPTO_GCM_TAG) : 0u;
  return ok;
}

bool link_secure_paired(void) { return x.st == S_PAIRED; }

uint32_t link_secure_strangers(void) { return strangers; }

bool link_secure_required(void) { return ever_paired || x.st == S_PAIRED || link_pairs_known(); }

uint8_t link_secure_resume(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  *olen = 0;
  if (len != LINK_PAIR_ID_LEN + 16u) return LINK_ERR_LENGTH;
  if (vault_key() == NULL) return LINK_ERR_LOCKED;        /* the pair keys are in the vault */
  if (!replaceable()) return LINK_ERR_BUSY;
  uint8_t key[LINK_PAIR_KEY_LEN], salt[32], okm[64];
  if (!link_pairs_find(p, key)) {                          /* unknown computer: pair with the code */
    strangers++;
    return LINK_ERR_NOT_FOUND;
  }
  wipe();
  refusal_poll_due = false;
  memcpy(salt, p + LINK_PAIR_ID_LEN, 16);
  bool ok = crypto_random(salt + 16, 16) && hkdf(salt, sizeof(salt), key, "InkVault link v5 resume", okm, 64);
  crypto_wipe(key, sizeof(key));
  if (!ok) {
    crypto_wipe(okm, sizeof(okm));
    return LINK_ERR_DEVICE;
  }
  memcpy(x.k_hd, okm, 32);
  memcpy(x.k_dh, okm + 32, 32);
  crypto_wipe(okm, sizeof(okm));
  x.st = S_PAIRED;
  x.rx_ctr = x.tx_ctr = 0;
  x.proven = false;                                       /* until its first authentic frame */
  ever_paired = true;
  memcpy(out, salt + 16, 16);
  *olen = 16;
  return LINK_OK;
}

void link_secure_end(void)
{
  wipe();
}

bool link_secure_pairing(void) { return x.st == S_ASK; }

bool link_secure_pair_poll_due(void) { return (x.st == S_PAIRED && x.pair_poll_due) || refusal_poll_due; }

void link_secure_pair_poll_done(void)
{
  x.pair_poll_due = false;
  refusal_poll_due = false;
}

void link_secure_poll(bool host, uint8_t owner)
{
  if (x.st == S_NONE) return;
  if (vault_key() == NULL || !host) {
    wipe();                                               /* lock, USB reset, port closed */
    return;
  }
  if (x.st == S_ASK) {
    /* the application's "yes" counts only after the owner held B4 on the pairing screen (kconfirm.h) */
    if (owner == LINK_PAIR_YES && kernel_serving((const void *)link_secure_poll) && !kconfirm_take(KC_OP_PAIR, 0u)) {
      owner = LINK_PAIR_WAIT;
    }
    if (owner == LINK_PAIR_YES) {
      uint32_t now = 0;
      if (!rtc_clock_get_unix(&now, NULL)) now = 0;
      (void)link_pairs_add(x.pk, now);                    /* this computer may resume from now on */
      crypto_wipe(x.pk, sizeof(x.pk));
      x.st = S_PAIRED;
      x.rx_ctr = x.tx_ctr = 0;
      x.pair_poll_due = true;
      x.proven = true;                                    /* confirmed by the owner */
      ever_paired = true;
    } else if (owner == LINK_PAIR_NO) {
      wipe();                                             /* refused or timed out */
      strangers++;
      refusal_poll_due = true;                            /* the host learns "refused" (4), not 17 */
    }
  }
}

void link_secure_status(char *out, uint32_t max)
{
  static const char *const names[] = { "plain", "committed", "waiting for the owner", "SECURE" };
  snprintf(out, max, "link     %s%s, rx %lu, tx %lu, paired computers %s", names[x.st],
           (x.st == S_PAIRED && !x.proven) ? " (resumed, not used yet)" : "", (unsigned long)x.rx_ctr,
           (unsigned long)x.tx_ctr, link_pairs_known() ? "yes" : "none");
}
