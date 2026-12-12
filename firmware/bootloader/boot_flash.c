/* Bank-1 flash writes of the bootloader: the version floor page, the manifest page and the application slot only.
 * Register level through the LL driver; never touches option bytes (no OPTCR / OPTKEYR access). */
#include "boot.h"

#include <string.h>

#include "stm32_hal.h"
#include "stm32c5xx_ll_flash.h"

#define TIMEOUT_MS 200u

static bool wait_idle(void)
{
  uint32_t t0 = boot_ms();
  while (LL_FLASH_IsActiveFlag_BSY(FLASH) || LL_FLASH_IsActiveFlag_WBNE(FLASH) || LL_FLASH_IsActiveFlag_DBNE(FLASH)) {
    if (boot_ms() - t0 > TIMEOUT_MS) return false;
  }
  return true;
}

static bool errors(void)
{
  uint32_t e = FLASH->SR & LL_FLASH_FLAG_ERRORS_ALL;
  if (e) LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL);
  return e != 0u;
}

static void unlock(void)
{
  if (LL_FLASH_IsLocked(FLASH)) {          /* a second unlock would lock it until reset */
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY1);
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY2);
  }
}

static bool in_slot(uint32_t addr, size_t len)
{
  if (addr >= IV_FLOOR_ADDR && addr < IV_FLOOR_ADDR + IV_PAGE_SIZE)       /* the version floor page */
    return len <= IV_FLOOR_ADDR + IV_PAGE_SIZE - addr;
  return addr >= IV_MAN_ADDR && addr < IV_APP_END && len <= IV_APP_END - addr;
}

bool bf_erase(uint32_t addr)
{
  if (!in_slot(addr, IV_PAGE_SIZE) || (addr % IV_PAGE_SIZE) != 0u) return false;
  uint32_t page = (addr - IV_BOOT_BASE) / IV_PAGE_SIZE;
  if (!wait_idle()) return false;
  LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL | LL_FLASH_FLAG_EOP);
  unlock();
  LL_FLASH_StartErasePage(FLASH, LL_FLASH_ERASE_BANK_1, LL_FLASH_ERASE_USER_AREA, page);
  bool ok = wait_idle();
  LL_FLASH_DisablePageErase(FLASH);
  ok = ok && !errors();
  LL_FLASH_Lock(FLASH);
  const uint32_t *p = (const uint32_t *)addr;
  for (uint32_t i = 0; ok && i < IV_PAGE_SIZE / 4u; i++) {
    if (p[i] != 0xFFFFFFFFu) ok = false;
  }
  return ok;
}

bool bf_program(uint32_t addr, const void *data, size_t len)
{
  const uint8_t *src = data;
  if (!in_slot(addr, len) || (addr % 16u) != 0u || (len % 16u) != 0u) return false;
  if (!wait_idle()) return false;
  LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL | LL_FLASH_FLAG_EOP);
  unlock();
  LL_FLASH_EnableProgramming(FLASH);
  bool ok = true;
  for (size_t i = 0; ok && i < len; i += 16u) {
    volatile uint32_t *dst = (volatile uint32_t *)(addr + i);
    uint32_t w[4];
    memcpy(w, src + i, sizeof(w));
    for (int k = 0; k < 4; k++) dst[k] = w[k];   /* the 4th word starts the 128-bit write */
    __DSB();
    ok = wait_idle() && !errors();
  }
  LL_FLASH_DisableProgramming(FLASH);
  LL_FLASH_Lock(FLASH);
  return ok && memcmp((const void *)addr, data, len) == 0;
}
