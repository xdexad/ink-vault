/* Firmware platform of the PIV applet (piv_port.h): slot 9A lives in one vault
 * entry of type ENTRY_KEY (encrypted at rest like every record), crypto on
 * the PKA / HASH / RNG, the card is present while the vault is unlocked.
 *
 * Record fields (tags 64..69 are outside every link whitelist; link PUT
 * refuses ENTRY_KEY records): title "PIV 9A key", slot, private scalar
 * (secret), public key, certificate DER, PIV PIN (secret), PIN tries. */
#include "piv_port.h"

#include <string.h>

#include "console.h"
#include "crypto.h"
#include "ecc_p256.h"
#include "entries.h"
#include "main.h"
#include "mx_pka.h"
#include "piv_scan.h"
#include "sandbox.h"
#include "vault.h"
#include "vlog.h"

#define TAG_SLOT   64u
#define TAG_PRIV   65u
#define TAG_PUB    66u
#define TAG_CERT   67u
#define TAG_PIN    68u
#define TAG_TRIES  69u

#define SLOT_9A    0x9Au
#define PKA_TIMEOUT_MS 1000u

static const char TITLE[] = "PIV 9A key";
static const uint8_t DEFAULT_PIN[PIV_PIN_LEN] = { '1', '2', '3', '4', '5', '6', 0xFF, 0xFF };

bool piv_port_present(void)
{
  return vault_state() == VAULT_UNLOCKED;
}

/* id of the slot 9A record, 0 if none */
static uint16_t find(void)
{
  for (uint16_t id = vlog_next(0); id != 0u && id < VLOG_ID_ENTRY_END; id = vlog_next(id)) {
    uint8_t type = 0;
    if (!vlog_exists(id, &type, NULL) || type != ENTRY_KEY) continue;
    uint8_t slot = 0;
    uint16_t l = 0;
    if (entry_field(id, (entry_field_t)TAG_SLOT, &slot, 1, &l) == VLOG_OK && l == 1u && slot == SLOT_9A) return id;
  }
  return 0;
}

bool piv_port_load(piv_slot_t *s)
{
  memset(s, 0, sizeof(*s));
  memcpy(s->pin, DEFAULT_PIN, sizeof(DEFAULT_PIN));
  s->tries = PIV_PIN_TRIES;
  if (!piv_port_present()) return false;
  uint16_t id = find();
  if (id == 0u) return true;
  uint16_t l = 0;
  if (entry_field(id, (entry_field_t)TAG_PUB, s->pub, sizeof(s->pub), &l) != VLOG_OK) return false;
  s->has_key = (l == PIV_P256_PUB);
  if (entry_field(id, (entry_field_t)TAG_CERT, s->cert, sizeof(s->cert), &l) != VLOG_OK) return false;
  s->cert_len = l;
  uint8_t pin[PIV_PIN_LEN];
  if (entry_field(id, (entry_field_t)TAG_PIN, pin, sizeof(pin), &l) == VLOG_OK && l == PIV_PIN_LEN) {
    memcpy(s->pin, pin, sizeof(pin));
  }
  crypto_wipe(pin, sizeof(pin));
  uint8_t t = 0;
  if (entry_field(id, (entry_field_t)TAG_TRIES, &t, 1, &l) == VLOG_OK && l == 1u && t <= PIV_PIN_TRIES) s->tries = t;
  return true;
}

bool piv_port_save(const piv_slot_t *s, const uint8_t *d)
{
  if (!piv_port_present()) return false;
  uint16_t id = find();
  uint8_t slot = SLOT_9A;
  entry_field_desc_t f[7];
  uint32_t n = 0;
  f[n++] = (entry_field_desc_t){ FIELD_TITLE, (uint16_t)(sizeof(TITLE) - 1u), TITLE };
  f[n++] = (entry_field_desc_t){ TAG_SLOT, 1, &slot };
  if (s->has_key) f[n++] = (entry_field_desc_t){ TAG_PUB, PIV_P256_PUB, s->pub };
  f[n++] = (entry_field_desc_t){ TAG_CERT, s->cert_len, s->cert };      /* len 0 removes it */
  f[n++] = (entry_field_desc_t){ TAG_PIN, PIV_PIN_LEN, s->pin };
  f[n++] = (entry_field_desc_t){ TAG_TRIES, 1, &s->tries };
  if (d) f[n++] = (entry_field_desc_t){ TAG_PRIV, PIV_P256_LEN, d };
  return entry_update(&id, ENTRY_KEY, f, n) == VLOG_OK;
}

bool piv_port_save_tries(uint8_t tries)
{
  if (!piv_port_present()) return false;
  uint16_t id = find();
  if (id == 0u) {                       /* no record yet: create one with the default PIN */
    piv_slot_t s;
    if (!piv_port_load(&s)) return false;
    s.tries = tries;
    bool ok = piv_port_save(&s, NULL);
    crypto_wipe(&s, sizeof(s));
    return ok;
  }
  entry_field_desc_t f = { TAG_TRIES, 1, &tries };
  return entry_update(&id, 0, &f, 1) == VLOG_OK;
}

bool piv_port_priv(uint8_t d[PIV_P256_LEN])
{
  if (!piv_port_present()) return false;
  uint16_t id = find();
  uint16_t l = 0;
  if (id == 0u || entry_field(id, (entry_field_t)TAG_PRIV, d, PIV_P256_LEN, &l) != VLOG_OK || l != PIV_P256_LEN) {
    crypto_wipe(d, PIV_P256_LEN);
    return false;
  }
  return true;
}

bool piv_port_keygen(uint8_t d[PIV_P256_LEN], uint8_t pub[PIV_P256_PUB])
{
  return ecc_p256_keygen(d, pub);
}

/* ------------------------------------------------------------------ */
/* ECDSA P-256 sign on the PKA (protected mode) */

static const uint8_t P[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8_t A_ABS[32] = {
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3 };
static const uint8_t B[32] = {
  0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7, 0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86, 0xBC,
  0x65, 0x1D, 0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6, 0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2, 0x60, 0x4B };
static const uint8_t GX[32] = {
  0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
  0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96 };
static const uint8_t GY[32] = {
  0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
  0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5 };
static const uint8_t N[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51 };

static int cmp32(const uint8_t *a, const uint8_t *b)
{
  for (int i = 0; i < 32; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

static bool zero32(const uint8_t *a)
{
  uint8_t acc = 0;
  for (int i = 0; i < 32; i++) acc |= a[i];
  return acc == 0u;
}

bool piv_fw_verify(const uint8_t pub[PIV_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32]);

bool piv_port_sign(const uint8_t d[PIV_P256_LEN], const uint8_t pub[PIV_P256_PUB], const uint8_t h[32],
                   uint8_t r[32], uint8_t s[32])
{
  hal_pka_handle_t *pka = mx_pka_gethandle();
  uint8_t k[32], x[40], y[40], rr[40], ss[40];
  bool ok = false;
  for (int tries = 0; tries < 8 && !ok; tries++) {
    if (!crypto_random(k, sizeof(k))) break;
    if (zero32(k) || cmp32(k, N) >= 0) continue;
    hal_pka_ecdsa_signature_protect_config_t c = {
      .prime_order_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u, .p_coeff = A_ABS, .p_coeff_b = B,
      .p_modulus = P, .p_integer = k, .p_base_pt_x = GX, .p_base_pt_y = GY, .p_hash = h, .p_private_key = d,
      .p_prime_order = N,
    };
    hal_pka_ecdsa_signature_protect_result_t res = { .p_r_sign = rr, .p_s_sign = ss };
    hal_pka_ecdsa_signature_result_ext_config_t ext = { .p_pt_x = x, .p_pt_y = y };
    if (HAL_PKA_ECDSA_SetConfigSignatureProtect(pka, &c) == HAL_OK && HAL_PKA_Compute(pka, PKA_TIMEOUT_MS) == HAL_OK &&
        HAL_PKA_ECDSA_GetResultSignatureProtect(pka, &res, &ext) == 32u && !zero32(rr) && !zero32(ss)) {
      memcpy(r, rr, 32);
      memcpy(s, ss, 32);
      ok = true;
    }
    (void)HAL_PKA_RAMMassErase(pka);
    /* fault check: never return a signature that does not verify */
    if (ok && pub != NULL && !piv_fw_verify(pub, h, r, s)) {
      crypto_wipe(r, 32);
      crypto_wipe(s, 32);
      ok = false;
    }
  }
  crypto_wipe(k, sizeof(k));
  crypto_wipe(x, sizeof(x));
  crypto_wipe(y, sizeof(y));
  crypto_wipe(rr, sizeof(rr));
  crypto_wipe(ss, sizeof(ss));
  return ok;
}

/* Hardware verification of a signature (console self-test). */
bool piv_fw_verify(const uint8_t pub[PIV_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32])
{
  hal_pka_handle_t *pka = mx_pka_gethandle();
  hal_pka_ecdsa_verif_config_t c = {
    .prime_order_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u, .p_coeff = A_ABS, .p_modulus = P,
    .p_base_pt_x = GX, .p_base_pt_y = GY, .p_pub_key_curve_pt_x = pub + 1, .p_pub_key_curve_pt_y = pub + 33,
    .p_r_sign = r, .p_s_sign = s, .p_hash = h, .p_prime_order = N,
  };
  bool ok = HAL_PKA_ECDSA_SetConfigVerifSignature(pka, &c) == HAL_OK && HAL_PKA_Compute(pka, PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECDSA_IsValidVerifSignature(pka) == PKA_ECDSA_SIGNATURE_VALID;
  (void)HAL_PKA_RAMMassErase(pka);
  return ok;
}

/* ------------------------------------------------------------------ */

bool piv_port_sha256(const void *data, size_t len, uint8_t out[32])
{
  return crypto_sha256(data, len, out);
}

bool piv_port_random(void *buf, size_t len)
{
  return crypto_random(buf, len);
}

void piv_port_guid(uint8_t guid[16])
{
  static const char tag[] = "InkVault PIV";
  uint8_t in[12 + sizeof(tag) - 1u], h[32];
  /* the UID registers allow 32-bit reads only: a byte-wise memcpy is a bus fault (st-errata.md) */
  const volatile uint32_t *uid = (const volatile uint32_t *)UID_BASE;
  for (int i = 0; i < 3; i++) {
    uint32_t w = uid[i];
    memcpy(&in[4 * i], &w, 4);
  }
  memcpy(in + 12, tag, sizeof(tag) - 1u);
  if (!crypto_sha256(in, sizeof(in), h)) memset(h, 0, sizeof(h));
  memcpy(guid, h, 16);
}

void piv_port_wipe(void *p, size_t len)
{
  crypto_wipe(p, len);
}

/* The command data parsers run unprivileged in the sandbox (piv_scan.h, sandbox.h). */
_Static_assert(sizeof(piv_scan_t) <= SANDBOX_DATA_SIZE, "PIV parser data fits the sandbox");

void *piv_port_scan_area(void)
{
  return sandbox_data();
}

uint32_t piv_port_scan(piv_scan_fn fn, void *arg)
{
  return sandbox_call(fn, arg);
}

/* Console self-test (kernel call): sign with a fresh key, verify, verify a tampered hash. */
void piv_port_selftest(void)
{
  uint8_t d[32], pub[65], h[32], r[32], sg[32];
  bool ok = ecc_p256_keygen(d, pub) && crypto_sha256("InkVault PIV selftest", sizeof("InkVault PIV selftest") - 1u, h) &&
            piv_port_sign(d, NULL, h, r, sg);
  bool good = ok && piv_fw_verify(pub, h, r, sg);
  h[0] ^= 1u;
  bool bad = ok && piv_fw_verify(pub, h, r, sg);
  crypto_wipe(d, sizeof(d));
  console_printf("ccid selftest: ECDSA P-256 sign %s, verify %s, tampered hash %s -> %s\n", ok ? "ok" : "FAILED",
                 good ? "ok" : "FAILED", bad ? "ACCEPTED" : "rejected", ok && good && !bad ? "PASS" : "FAIL");
}
