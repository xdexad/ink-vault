/* NIST P-256 on the PKA, see ecc_p256.h. */
#include "ecc_p256.h"

#include <string.h>

#include "crypto.h"
#include "main.h"
#include "mx_pka.h"

#define PKA_TIMEOUT_MS 1000u

static const uint8_t P[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8_t A_ABS[32] = {   /* a = -3: |a| with coeff_sign 1 */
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

static uint8_t mont[32];            /* Montgomery parameter of P for the point check */
static bool mont_ok;

static hal_pka_handle_t *pka(void) { return mx_pka_gethandle(); }

static void pka_wipe(void) { (void)HAL_PKA_RAMMassErase(pka()); }

/* big-endian compare of 32-byte numbers */
static int cmp32(const uint8_t *a, const uint8_t *b)
{
  for (int i = 0; i < 32; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

static bool is_zero32(const uint8_t *a)
{
  uint8_t acc = 0;
  for (int i = 0; i < 32; i++) acc |= a[i];
  return acc == 0u;
}

static bool montgomery(void)
{
  if (mont_ok) return true;
  hal_pka_montgomery_config_t c = { .size_byte = 32, .p_operand = P };
  if (HAL_PKA_SetConfigMontgomery(pka(), &c) != HAL_OK || HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) != HAL_OK) return false;
  mont_ok = HAL_PKA_GetResultMontgomery(pka(), mont) != 0u;
  return mont_ok;
}

/* out = k * (x, y), k in [1, n-1] */
static bool mul(const uint8_t k[32], const uint8_t x[32], const uint8_t y[32], uint8_t ox[32], uint8_t oy[32])
{
  hal_pka_ecc_mul_protect_config_t c = {
    .prime_order_size_byte = 32, .scalar_mul_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u,
    .p_coeff_a = A_ABS, .p_coeff_b = B, .p_modulus = P, .p_pt_x = x, .p_pt_y = y, .p_scalar_mul = k,
    .p_prime_order = N,
  };
  hal_pka_ecc_mul_protect_result_t r = { .p_pt_x = ox, .p_pt_y = oy };
  bool ok = HAL_PKA_ECC_SetConfigMulProtect(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECC_GetResultMulProtect(pka(), &r) != 0u;
  pka_wipe();
  return ok;
}

bool ecc_p256_keygen(uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB])
{
  for (int tries = 0; tries < 16; tries++) {          /* rejection sampling: 1 <= d < n */
    if (!crypto_random(d, ECC_P256_LEN)) return false;
    if (!is_zero32(d) && cmp32(d, N) < 0) {
      pub[0] = 0x04u;
      return mul(d, GX, GY, pub + 1, pub + 33);
    }
  }
  crypto_wipe(d, ECC_P256_LEN);
  return false;
}

bool ecc_p256_pub_ok(const uint8_t pub[ECC_P256_PUB])
{
  if (pub[0] != 0x04u || cmp32(pub + 1, P) >= 0 || cmp32(pub + 33, P) >= 0 || !montgomery()) return false;
  hal_pka_point_check_config_t c = {
    .modulus_size_byte = 32, .coeff_sign = 1u, .p_montgomery_param = mont, .p_coeff_a = A_ABS, .p_coeff_b = B,
    .p_modulus = P, .p_pt_x = pub + 1, .p_pt_y = pub + 33,
  };
  bool ok = HAL_PKA_ECC_SetConfigPointCheck(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECC_IsPointCheckOnCurve(pka()) == PKA_ECC_POINT_ON_CURVE;
  pka_wipe();
  return ok;
}

bool ecc_p256_ecdh(const uint8_t d[ECC_P256_LEN], const uint8_t peer[ECC_P256_PUB], uint8_t secret[ECC_P256_LEN])
{
  uint8_t y[32];
  bool ok = ecc_p256_pub_ok(peer) && mul(d, peer + 1, peer + 33, secret, y) && !is_zero32(secret);
  crypto_wipe(y, sizeof(y));
  if (!ok) crypto_wipe(secret, ECC_P256_LEN);
  return ok;
}

bool ecc_p256_priv_ok(const uint8_t d[ECC_P256_LEN])
{
  return !is_zero32(d) && cmp32(d, N) < 0;
}

bool ecc_p256_pub_from(const uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB])
{
  if (!ecc_p256_priv_ok(d)) return false;
  pub[0] = 0x04u;
  return mul(d, GX, GY, pub + 1, pub + 33);
}

bool ecc_p256_verify(const uint8_t pub[ECC_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32])
{
  hal_pka_ecdsa_verif_config_t c = {
    .prime_order_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u, .p_coeff = A_ABS, .p_modulus = P,
    .p_base_pt_x = GX, .p_base_pt_y = GY, .p_pub_key_curve_pt_x = pub + 1, .p_pub_key_curve_pt_y = pub + 33,
    .p_r_sign = r, .p_s_sign = s, .p_hash = h, .p_prime_order = N,
  };
  bool ok = HAL_PKA_ECDSA_SetConfigVerifSignature(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECDSA_IsValidVerifSignature(pka()) == PKA_ECDSA_SIGNATURE_VALID;
  pka_wipe();
  return ok;
}

bool ecc_p256_sign(const uint8_t d[ECC_P256_LEN], const uint8_t *pub, const uint8_t h[32], uint8_t r[32], uint8_t s[32])
{
  uint8_t k[32], x[40], y[40], rr[40], ss[40];
  bool ok = false;
  for (int tries = 0; tries < 8 && !ok; tries++) {
    if (!crypto_random(k, sizeof(k))) break;
    if (is_zero32(k) || cmp32(k, N) >= 0) continue;
    hal_pka_ecdsa_signature_protect_config_t c = {
      .prime_order_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u, .p_coeff = A_ABS, .p_coeff_b = B,
      .p_modulus = P, .p_integer = k, .p_base_pt_x = GX, .p_base_pt_y = GY, .p_hash = h, .p_private_key = d,
      .p_prime_order = N,
    };
    hal_pka_ecdsa_signature_protect_result_t res = { .p_r_sign = rr, .p_s_sign = ss };
    hal_pka_ecdsa_signature_result_ext_config_t ext = { .p_pt_x = x, .p_pt_y = y };
    if (HAL_PKA_ECDSA_SetConfigSignatureProtect(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
        HAL_PKA_ECDSA_GetResultSignatureProtect(pka(), &res, &ext) == 32u && !is_zero32(rr) && !is_zero32(ss)) {
      memcpy(r, rr, 32);
      memcpy(s, ss, 32);
      ok = true;
    }
    pka_wipe();
    if (ok && pub != NULL && !ecc_p256_verify(pub, h, r, s)) {   /* fault check: never a bad signature */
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

bool ecc_p256_selftest(void)
{
  uint8_t one[32] = { 0 }, x[32], y[32], d1[32], d2[32], q1[65], q2[65], s1[32], s2[32];
  one[31] = 1;
  bool ok = mul(one, GX, GY, x, y) && memcmp(x, GX, 32) == 0 && memcmp(y, GY, 32) == 0;
  uint8_t g[65];
  g[0] = 0x04;
  memcpy(g + 1, GX, 32);
  memcpy(g + 33, GY, 32);
  ok = ok && ecc_p256_pub_ok(g);
  g[64] ^= 1u;                                         /* off the curve */
  ok = ok && !ecc_p256_pub_ok(g);
  ok = ok && ecc_p256_keygen(d1, q1) && ecc_p256_keygen(d2, q2) && ecc_p256_ecdh(d1, q2, s1) &&
       ecc_p256_ecdh(d2, q1, s2) && memcmp(s1, s2, 32) == 0;
  crypto_wipe(d1, sizeof(d1));
  crypto_wipe(d2, sizeof(d2));
  crypto_wipe(s1, sizeof(s1));
  crypto_wipe(s2, sizeof(s2));
  return ok;
}
