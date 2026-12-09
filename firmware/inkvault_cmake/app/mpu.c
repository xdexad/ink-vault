/* Memory protection unit, see mpu.h. */
#include "mpu.h"

#include <stdio.h>

#include "main.h"
#include "nvm.h"
#include "sandbox.h"

#define AP_RW_PRIV  0u      /* RBAR.AP: read/write, privileged only */
#define AP_RW_ANY   1u      /* read/write, any privilege */
#define AP_RO_ANY   3u      /* read-only, any privilege */

#define ATTR_CODE   0u      /* MAIR attr 0: normal, write-through, read-allocate (default map, code region) */
#define ATTR_SRAM   1u      /* MAIR attr 1: normal, write-back, read/write-allocate (default map, SRAM region) */
#define ATTR_NC     2u      /* MAIR attr 2: normal, non-cacheable: OTP / device info (a cacheable read of
                             * 0x08FFF800 is a BusFault) and the vault flash (always the programmed data) */

typedef struct {
  uint32_t base, limit;     /* limit = last byte */
  uint8_t ap, xn, attr;
} region_t;

#define SRAM_LAST   (SRAM2_BASE + 0x20000u - 1u)

static region_t regions[MPU_REGIONS_USED];

void mpu_init(void)
{
  uintptr_t sb = sandbox_base();
  /* SRAM is split around the sandbox arena (ARMv8-M regions must not overlap). */
  const region_t def[MPU_REGIONS_USED] = {
    { FLASH_BASE,       NVM_BASE - 1u,                   AP_RO_ANY,  0u, ATTR_CODE },
    { NVM_BASE,         NVM_BASE + NVM_SIZE - 1u,        AP_RW_PRIV, 1u, ATTR_NC },
    { FLASH_OTP_BASE,   0x08FFFFFFu,                     AP_RO_ANY,  1u, ATTR_NC },
    { SRAM1_BASE,       (uint32_t)sb - 1u,               AP_RW_PRIV, 1u, ATTR_SRAM },
    { 0x00000000u,      0x00000FFFu,                     AP_RO_ANY,  1u, ATTR_CODE },
    { (uint32_t)sb,     (uint32_t)sb + SANDBOX_SIZE - 1u, AP_RW_ANY, 1u, ATTR_SRAM },
    { (uint32_t)sb + SANDBOX_SIZE, SRAM_LAST,            AP_RW_PRIV, 1u, ATTR_SRAM },
  };
  for (uint32_t n = 0; n < MPU_REGIONS_USED; n++) regions[n] = def[n];
  __DMB();
  MPU->CTRL = 0u;
  MPU->MAIR0 = (0xAAu << (8u * ATTR_CODE)) | (0xFFu << (8u * ATTR_SRAM)) | (0x44u << (8u * ATTR_NC));
  for (uint32_t n = 0; n < MPU_REGIONS_USED; n++) {
    const region_t *r = &regions[n];
    MPU->RNR = n;
    MPU->RBAR = (r->base & MPU_RBAR_BASE_Msk) | ((uint32_t)r->ap << MPU_RBAR_AP_Pos) |
                ((uint32_t)r->xn << MPU_RBAR_XN_Pos);
    MPU->RLAR = (r->limit & MPU_RLAR_LIMIT_Msk) | ((uint32_t)r->attr << MPU_RLAR_AttrIndx_Pos) | MPU_RLAR_EN_Msk;
  }
  MPU->CTRL = MPU_CTRL_PRIVDEFENA_Msk | MPU_CTRL_ENABLE_Msk;
  __DSB();
  __ISB();
}

uintptr_t mpu_null_addr(void)
{
  return (uintptr_t)0x20u;    /* not 0: the compiler may treat a store to NULL as undefined and drop it */
}

bool mpu_enabled(void)
{
  return (MPU->CTRL & MPU_CTRL_ENABLE_Msk) != 0u;
}

bool mpu_region_str(uint32_t n, char *out, uint32_t max)
{
  if (n >= MPU_REGIONS_USED) return false;
  MPU->RNR = n;
  uint32_t rbar = MPU->RBAR, rlar = MPU->RLAR;
  static const char *const ap[4] = { "RW priv", "RW any", "RO priv", "RO any" };
  snprintf(out, max, "%lu %08lX-%08lX %-7s %s%s", (unsigned long)n, (unsigned long)(rbar & MPU_RBAR_BASE_Msk),
           (unsigned long)((rlar & MPU_RLAR_LIMIT_Msk) | 0x1Fu), ap[(rbar & MPU_RBAR_AP_Msk) >> MPU_RBAR_AP_Pos],
           (rbar & MPU_RBAR_XN_Msk) ? "XN" : "X ", (rlar & MPU_RLAR_EN_Msk) ? "" : " (off)");
  return true;
}
