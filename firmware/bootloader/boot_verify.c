/* Signature and hash checks on the HASH and PKA peripherals (ECDSA P-256 verification), see boot.h.
 * The clocks the checks need are switched on here and everything goes back to its reset state in
 * bv_off() before the application starts. */
#include "boot.h"

#include <string.h>

#include "boot_keys.h"
#include "stm32_hal.h"

#define TIMEOUT_MS 2000u

static const uint8_t P[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8_t A_ABS[32] = {   /* a = -3: |a| with coeff_sign 1 */
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3 };
static const uint8_t GX[32] = {
  0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
  0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96 };
static const uint8_t GY[32] = {
  0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
  0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5 };
static const uint8_t N[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51 };

#if BOOT_RELEASE
static const uint8_t *const keys[] = { boot_key_release };
#else
static const uint8_t *const keys[] = { boot_key_release, boot_key_dev };
#endif
#define KEY_COUNT ((int)(sizeof(keys) / sizeof(keys[0])))

static hal_hash_handle_t hash;
static hal_pka_handle_t pka;
static bool hash_on, pka_on, hse_was_on;
static uint32_t ccipr2_saved;

bool boot_is_dev(void) { return !BOOT_RELEASE; }

const uint8_t *bv_key(int index) { return (index >= 0 && index < KEY_COUNT) ? keys[index] : NULL; }

static bool hash_start(void)
{
  if (hash_on) return true;
  if (HAL_HASH_Init(&hash, HAL_HASH) != HAL_OK) return false;
  HAL_RCC_HASH_EnableClock();
  hash_on = true;
  return true;
}

bool bv_sha256(const void *data, size_t len, uint8_t out[32])
{
  if (!hash_start()) return false;
  hal_hash_config_t cfg = { .data_swapping = HAL_HASH_DATA_SWAP_BYTE, .algorithm = HAL_HASH_ALGO_SHA256 };
  uint32_t got = 0;
  if (HAL_HASH_SetConfig(&hash, &cfg) != HAL_OK) return false;
  if (HAL_HASH_Compute(&hash, data, (uint32_t)len, out, 32u, &got, TIMEOUT_MS) != HAL_OK) return false;
  return got == 32u;
}

int bv_key_index(const uint8_t id[8])
{
  for (int i = 0; i < KEY_COUNT; i++) {
    uint8_t h[32];
    if (bv_sha256(keys[i], 65u, h) && memcmp(h, id, 8u) == 0) return i;
  }
  return -1;
}

static bool pka_start(void)
{
  if (pka_on) return true;
  /* as the application's mx_pka_init: the PKA needs the RNG, whose kernel clock is CK48 = HSE */
  hse_was_on = (RCC->CR1 & RCC_CR1_HSEON) != 0u;
  ccipr2_saved = RCC->CCIPR2;
  if (!hse_was_on && HAL_RCC_HSE_Enable(HAL_RCC_HSE_ON) != HAL_OK) return false;
  if (HAL_RCC_CK48_SetKernelClkSource(HAL_RCC_CK48_CLK_SRC_HSE) != HAL_OK) return false;
  HAL_RCC_RNG_EnableClock();
  HAL_RCC_PKA_EnableClock();
  pka_on = true;
  return HAL_PKA_Init(&pka, HAL_PKA1) == HAL_OK;
}

/* 1 <= v <= n - 1 (big endian): the PKA does steps 4-7 of the verification only (RM0522 30.3.5), step 1 is ours */
static bool in_range(const uint8_t v[32])
{
  bool nonzero = false;
  for (int i = 0; i < 32; i++) nonzero |= v[i] != 0u;
  if (!nonzero) return false;
  for (int i = 0; i < 32; i++) {
    if (v[i] != N[i]) return v[i] < N[i];
  }
  return false;                              /* equal to n */
}

bool bv_p256_verify(const uint8_t pub[65], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32])
{
  if (pub[0] != 0x04u || !in_range(r) || !in_range(s) || !pka_start()) return false;
  hal_pka_ecdsa_verif_config_t c = {
    .prime_order_size_byte = 32, .modulus_size_byte = 32, .coeff_sign = 1u, .p_coeff = A_ABS, .p_modulus = P,
    .p_base_pt_x = GX, .p_base_pt_y = GY, .p_pub_key_curve_pt_x = pub + 1, .p_pub_key_curve_pt_y = pub + 33,
    .p_r_sign = r, .p_s_sign = s, .p_hash = h, .p_prime_order = N,
  };
  bool ok = HAL_PKA_ECDSA_SetConfigVerifSignature(&pka, &c) == HAL_OK && HAL_PKA_Compute(&pka, TIMEOUT_MS) == HAL_OK &&
            HAL_PKA_ECDSA_IsValidVerifSignature(&pka) == PKA_ECDSA_SIGNATURE_VALID;
  (void)HAL_PKA_RAMMassErase(&pka);
  return ok;
}

void bv_off(void)
{
  if (hash_on) {
    HAL_HASH_DeInit(&hash);
    HAL_RCC_HASH_Reset();
    HAL_RCC_HASH_DisableClock();
    hash_on = false;
  }
  if (pka_on) {
    HAL_PKA_DeInit(&pka);
    HAL_RCC_PKA_Reset();
    HAL_RCC_PKA_DisableClock();
    HAL_RCC_RNG_Reset();
    HAL_RCC_RNG_DisableClock();
    RCC->CCIPR2 = ccipr2_saved;
    if (!hse_was_on) (void)HAL_RCC_HSE_Disable();
    pka_on = false;
  }
}

const char *bv_manifest(const iv_manifest_t *m, int *key_index)
{
  if (m->magic != IV_MAN_MAGIC || m->format != IV_MAN_FORMAT || m->size != IV_MAN_SIZE) return "not an InkVault image";
  if (m->load_addr != IV_APP_ADDR || m->page_size != IV_PAGE_SIZE) return "another flash layout";
  if (m->image_size < 1024u || m->image_size > IV_APP_MAX) return "bad image size";
  int k = bv_key_index(m->key_id);
  if (k < 0) return "unknown signing key";
  if ((m->flags & IV_FLAG_DEV) && !boot_is_dev()) return "development image";
  uint8_t h[32];
  if (!bv_sha256(m, IV_MAN_SIGNED, h)) return "hash unit";
  if (!bv_p256_verify(keys[k], h, m->sig_r, m->sig_s)) return "bad signature";
  if (key_index) *key_index = k;
  return NULL;
}

bool bv_installed(int *key_index)
{
  const iv_manifest_t *m = (const iv_manifest_t *)IV_MAN_ADDR;
  boot_ecc_page = IV_MAN_ADDR;              /* an unreadable manifest or image: erase the manifest (update mode) */
  bool ok = bv_manifest(m, key_index) == NULL;
  uint8_t h[32];
  ok = ok && bv_sha256((const void *)IV_APP_ADDR, m->image_size, h) && memcmp(h, m->image_sha256, 32u) == 0;
  boot_ecc_page = 0u;
  return ok;
}
