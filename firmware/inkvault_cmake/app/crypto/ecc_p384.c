/* NIST P-384 on the PKA, see ecc_p384.h. The same steps as ecc_p256.c with 48-byte operands; kept apart so
 * that the P-256 code of the link pairing and the passkeys stays as it is. */
#include "ecc_p384.h"

#include <string.h>

#include "crypto.h"
#include "main.h"
#include "mx_pka.h"

#define PKA_TIMEOUT_MS 2000u
#define L              ECC_P384_LEN

static const uint8_t P[48] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8_t A_ABS[48] = {   /* a = -3: |a| with coeff_sign 1 */
  [47] = 3 };
static const uint8_t B[48] = {
  0xB3, 0x31, 0x2F, 0xA7, 0xE2, 0x3E, 0xE7, 0xE4, 0x98, 0x8E, 0x05, 0x6B, 0xE3, 0xF8, 0x2D, 0x19,
  0x18, 0x1D, 0x9C, 0x6E, 0xFE, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8F, 0x50, 0x13, 0x87, 0x5A,
  0xC6, 0x56, 0x39, 0x8D, 0x8A, 0x2E, 0xD1, 0x9D, 0x2A, 0x85, 0xC8, 0xED, 0xD3, 0xEC, 0x2A, 0xEF };
static const uint8_t GX[48] = {
  0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD, 0x74,
  0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A, 0x38,
  0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A, 0xB7 };
static const uint8_t GY[48] = {
  0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC, 0x29,
  0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8, 0xC0,
  0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E, 0x5F };
static const uint8_t N[48] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
  0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73 };

static uint8_t mont[L];             /* Montgomery parameter of P for the point check */
static bool mont_ok;

static hal_pka_handle_t *pka(void) { return mx_pka_gethandle(); }

static void pka_wipe(void) { (void)HAL_PKA_RAMMassErase(pka()); }

/* big-endian compare of 48-byte numbers */
static int cmp(const uint8_t *a, const uint8_t *b)
{
  for (unsigned i = 0; i < L; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

static bool is_zero(const uint8_t *a)
{
  uint8_t acc = 0;
  for (unsigned i = 0; i < L; i++) acc |= a[i];
  return acc == 0u;
}

/* The Montgomery parameter of P, read straight from the PKA RAM (little-endian words): HAL_PKA_GetResultMontgomery
 * returns only the significant bytes, left-aligned, so a value with a leading zero byte comes out shifted and the
 * point check then refuses every point (st-errata.md). */
static bool montgomery(void)
{
  if (mont_ok) return true;
  pka_wipe();
  hal_pka_montgomery_config_t c = { .size_byte = L, .p_operand = P };
  bool ok = HAL_PKA_SetConfigMontgomery(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK;
  if (ok) {
    const volatile uint8_t *ram = &PKA->RAM[PKA_MONTGOMERY_PARAM_OUT_PARAMETER * 4u];
    for (unsigned k = 0; k < L; k++) mont[L - 1u - k] = ram[k];
  }
  pka_wipe();
  mont_ok = ok && !is_zero(mont);
  return mont_ok;
}

/* out = k * (x, y), k in [1, n-1] */
static bool mul(const uint8_t k[L], const uint8_t x[L], const uint8_t y[L], uint8_t ox[L], uint8_t oy[L])
{
  hal_pka_ecc_mul_protect_config_t c = {
    .prime_order_size_byte = L, .scalar_mul_size_byte = L, .modulus_size_byte = L, .coeff_sign = 1u,
    .p_coeff_a = A_ABS, .p_coeff_b = B, .p_modulus = P, .p_pt_x = x, .p_pt_y = y, .p_scalar_mul = k,
    .p_prime_order = N,
  };
  hal_pka_ecc_mul_protect_result_t r = { .p_pt_x = ox, .p_pt_y = oy };
  bool ok = HAL_PKA_ECC_SetConfigMulProtect(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECC_GetResultMulProtect(pka(), &r) != 0u;
  pka_wipe();
  return ok;
}

bool ecc_p384_keygen(uint8_t d[ECC_P384_LEN], uint8_t pub[ECC_P384_PUB])
{
  for (int tries = 0; tries < 16; tries++) {          /* rejection sampling: 1 <= d < n */
    if (!crypto_random(d, L)) return false;
    if (!is_zero(d) && cmp(d, N) < 0) {
      pub[0] = 0x04u;
      return mul(d, GX, GY, pub + 1, pub + 1 + L);
    }
  }
  crypto_wipe(d, L);
  return false;
}

bool ecc_p384_pub_ok(const uint8_t pub[ECC_P384_PUB])
{
  if (pub[0] != 0x04u || cmp(pub + 1, P) >= 0 || cmp(pub + 1 + L, P) >= 0 || !montgomery()) return false;
  hal_pka_point_check_config_t c = {
    .modulus_size_byte = L, .coeff_sign = 1u, .p_montgomery_param = mont, .p_coeff_a = A_ABS, .p_coeff_b = B,
    .p_modulus = P, .p_pt_x = pub + 1, .p_pt_y = pub + 1 + L,
  };
  bool ok = HAL_PKA_ECC_SetConfigPointCheck(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECC_IsPointCheckOnCurve(pka()) == PKA_ECC_POINT_ON_CURVE;
  pka_wipe();
  return ok;
}

bool ecc_p384_ecdh(const uint8_t d[ECC_P384_LEN], const uint8_t peer[ECC_P384_PUB], uint8_t secret[ECC_P384_LEN])
{
  uint8_t y[L];
  bool ok = ecc_p384_pub_ok(peer) && mul(d, peer + 1, peer + 1 + L, secret, y) && !is_zero(secret);
  crypto_wipe(y, sizeof(y));
  if (!ok) crypto_wipe(secret, L);
  return ok;
}

bool ecc_p384_verify(const uint8_t pub[ECC_P384_PUB], const uint8_t h[ECC_P384_LEN], const uint8_t r[ECC_P384_LEN],
                     const uint8_t s[ECC_P384_LEN])
{
  hal_pka_ecdsa_verif_config_t c = {
    .prime_order_size_byte = L, .modulus_size_byte = L, .coeff_sign = 1u, .p_coeff = A_ABS, .p_modulus = P,
    .p_base_pt_x = GX, .p_base_pt_y = GY, .p_pub_key_curve_pt_x = pub + 1, .p_pub_key_curve_pt_y = pub + 1 + L,
    .p_r_sign = r, .p_s_sign = s, .p_hash = h, .p_prime_order = N,
  };
  bool ok = HAL_PKA_ECDSA_SetConfigVerifSignature(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECDSA_IsValidVerifSignature(pka()) == PKA_ECDSA_SIGNATURE_VALID;
  pka_wipe();
  return ok;
}

bool ecc_p384_sign(const uint8_t d[ECC_P384_LEN], const uint8_t *pub, const uint8_t h[ECC_P384_LEN],
                   uint8_t r[ECC_P384_LEN], uint8_t s[ECC_P384_LEN])
{
  uint8_t k[L], x[L + 8u], y[L + 8u], rr[L + 8u], ss[L + 8u];
  bool ok = false;
  for (int tries = 0; tries < 8 && !ok; tries++) {
    if (!crypto_random(k, sizeof(k))) break;
    if (is_zero(k) || cmp(k, N) >= 0) continue;
    hal_pka_ecdsa_signature_protect_config_t c = {
      .prime_order_size_byte = L, .modulus_size_byte = L, .coeff_sign = 1u, .p_coeff = A_ABS, .p_coeff_b = B,
      .p_modulus = P, .p_integer = k, .p_base_pt_x = GX, .p_base_pt_y = GY, .p_hash = h, .p_private_key = d,
      .p_prime_order = N,
    };
    hal_pka_ecdsa_signature_protect_result_t res = { .p_r_sign = rr, .p_s_sign = ss };
    hal_pka_ecdsa_signature_result_ext_config_t ext = { .p_pt_x = x, .p_pt_y = y };
    if (HAL_PKA_ECDSA_SetConfigSignatureProtect(pka(), &c) == HAL_OK && HAL_PKA_Compute(pka(), PKA_TIMEOUT_MS) == HAL_OK &&
        HAL_PKA_ECDSA_GetResultSignatureProtect(pka(), &res, &ext) == L && !is_zero(rr) && !is_zero(ss)) {
      memcpy(r, rr, L);
      memcpy(s, ss, L);
      ok = true;
    }
    pka_wipe();
    if (ok && pub != NULL && !ecc_p384_verify(pub, h, r, s)) {   /* fault check: never a bad signature */
      crypto_wipe(r, L);
      crypto_wipe(s, L);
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

bool ecc_p384_selftest(void)
{
  uint8_t one[L] = { 0 }, x[L], y[L], d1[L], d2[L], q1[ECC_P384_PUB], q2[ECC_P384_PUB], s1[L], s2[L];
  one[L - 1u] = 1;
  bool ok = mul(one, GX, GY, x, y) && memcmp(x, GX, L) == 0 && memcmp(y, GY, L) == 0;
  uint8_t g[ECC_P384_PUB];
  g[0] = 0x04;
  memcpy(g + 1, GX, L);
  memcpy(g + 1 + L, GY, L);
  ok = ok && ecc_p384_pub_ok(g);
  g[ECC_P384_PUB - 1u] ^= 1u;                          /* off the curve */
  ok = ok && !ecc_p384_pub_ok(g);
  ok = ok && ecc_p384_keygen(d1, q1) && ecc_p384_keygen(d2, q2) && ecc_p384_ecdh(d1, q2, s1) &&
       ecc_p384_ecdh(d2, q1, s2) && memcmp(s1, s2, L) == 0;
  crypto_wipe(d1, sizeof(d1));
  crypto_wipe(d2, sizeof(d2));
  crypto_wipe(s1, sizeof(s1));
  crypto_wipe(s2, sizeof(s2));
  return ok;
}
