/* Memory protection unit, see mpu.h. */
#include "mpu.h"

#include <stdio.h>

#include "main.h"
#include "nvm.h"

#define AP_RW_PRIV  0u      /* RBAR.AP: read/write, privileged only */
#define AP_RW_ANY   1u      /* read/write, any privilege */
#define AP_RO_ANY   3u      /* read-only, any privilege */

#define ATTR_CODE   0u      /* MAIR attr 0: normal, write-through, read-allocate (default map, code region) */
#define ATTR_SRAM   1u      /* MAIR attr 1: normal, write-back, read/write-allocate (default map, SRAM region) */
#define ATTR_NC     2u      /* MAIR attr 2: normal, non-cacheable: OTP / device info (a cacheable read of
                             * 0x08FFF800 is a BusFault) and the vault flash (always the programmed data) */
#define ATTR_DEV    3u      /* MAIR attr 3: device nGnRE (default map, peripherals) */

#define R_APP_RAM   4u      /* region numbers that change around a sandbox call */
#define R_APB       6u
#define R_APB2      7u

#define SRAM_LAST   (SRAM2_BASE + 0x20000u - 1u)
/* APB1 + APB2 without SPI1 (0x40013000..0x400133FF, the display: kernel only, epd_ssd1680.h) */
#define APB_FIRST   0x40000000u
#define APB_LAST    0x40012FFFu
#define APB2_FIRST  0x40013400u
#define APB2_LAST   0x4001FFFFu

typedef struct {
  uint32_t base, limit;     /* limit = last byte */
  uint8_t ap, xn, attr;
} region_t;

extern uint8_t __app_ram_start__[];   /* linker script: application part of SRAM1 + SRAM2 */
extern uint8_t __sram2_app_end__[];
extern uint8_t __kdata_start__[];

static region_t regions[MPU_REGIONS_USED];

static void program(uint32_t n)
{
  const region_t *r = &regions[n];
  MPU->RNR = n;
  MPU->RBAR = (r->base & MPU_RBAR_BASE_Msk) | ((uint32_t)r->ap << MPU_RBAR_AP_Pos) |
              ((uint32_t)r->xn << MPU_RBAR_XN_Pos);
  MPU->RLAR = (r->limit & MPU_RLAR_LIMIT_Msk) | ((uint32_t)r->attr << MPU_RLAR_AttrIndx_Pos) | MPU_RLAR_EN_Msk;
}

uintptr_t mpu_app_ram_start(void)
{
  return (uintptr_t)__app_ram_start__;
}

uintptr_t mpu_app_ram_end(void)
{
  return (uintptr_t)__sram2_app_end__;
}

uintptr_t mpu_kernel_ram_addr(void)
{
  return (uintptr_t)__kdata_start__;
}

void mpu_init(void)
{
  uint32_t app0 = (uint32_t)mpu_app_ram_start(), app1 = (uint32_t)mpu_app_ram_end();
  /* ARMv8-M regions must not overlap: SRAM is split into kernel / application / kernel. */
  const region_t def[MPU_REGIONS_USED] = {
    { FLASH_BASE,       NVM_BASE - 1u,                   AP_RO_ANY,  0u, ATTR_CODE },
    { NVM_BASE,         NVM_BASE + NVM_SIZE - 1u,        AP_RW_PRIV, 1u, ATTR_NC },
    { FLASH_OTP_BASE,   0x08FFFFFFu,                     AP_RO_ANY,  1u, ATTR_NC },
    { SRAM1_BASE,       app0 - 1u,                       AP_RW_PRIV, 1u, ATTR_SRAM },
    { app0,             app1 - 1u,                       AP_RW_ANY,  1u, ATTR_SRAM },
    { app1,             SRAM_LAST,                       AP_RW_PRIV, 1u, ATTR_SRAM },
    { APB_FIRST,        APB_LAST,                        AP_RW_ANY,  1u, ATTR_DEV },
    { APB2_FIRST,       APB2_LAST,                       AP_RW_ANY,  1u, ATTR_DEV },
  };
  for (uint32_t n = 0; n < MPU_REGIONS_USED; n++) regions[n] = def[n];
  __DMB();
  MPU->CTRL = 0u;
  MPU->MAIR0 = (0xAAu << (8u * ATTR_CODE)) | (0xFFu << (8u * ATTR_SRAM)) | (0x44u << (8u * ATTR_NC)) |
               (0x04u << (8u * ATTR_DEV));
  for (uint32_t n = 0; n < MPU_REGIONS_USED; n++) program(n);
  MPU->CTRL = MPU_CTRL_PRIVDEFENA_Msk | MPU_CTRL_ENABLE_Msk;
  __DSB();
  __ISB();
}

void mpu_bank1_writable(bool on)
{
  __DMB();
  MPU->RNR = 0u;
  if (on) MPU->RLAR = 0u;                          /* privileged default map: flash writable */
  else program(0u);
  __DSB();
  __ISB();
}

void mpu_sandbox_enter(uintptr_t base, uint32_t size)
{
  __DMB();
  MPU->RNR = R_APP_RAM;
  MPU->RLAR = 0u;                                  /* off while it changes */
  MPU->RBAR = ((uint32_t)base & MPU_RBAR_BASE_Msk) | (AP_RW_ANY << MPU_RBAR_AP_Pos) | MPU_RBAR_XN_Msk;
  MPU->RLAR = (((uint32_t)base + size - 1u) & MPU_RLAR_LIMIT_Msk) | (ATTR_SRAM << MPU_RLAR_AttrIndx_Pos) |
              MPU_RLAR_EN_Msk;
  MPU->RNR = R_APB;
  MPU->RLAR = 0u;
  MPU->RNR = R_APB2;
  MPU->RLAR = 0u;
  __DSB();
  __ISB();
}

void mpu_sandbox_exit(void)
{
  __DMB();
  MPU->RNR = R_APP_RAM;
  MPU->RLAR = 0u;
  program(R_APP_RAM);
  program(R_APB);
  program(R_APB2);
  __DSB();
  __ISB();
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
